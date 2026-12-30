//! Authenticated WebSocket event stream.
//!
//! The handshake is authenticated by the same session cookie as every other
//! route, and the connection is not trusted to stay authenticated: the session
//! is revalidated periodically so revocation or expiry closes an open socket
//! rather than letting it outlive the session that opened it.

use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::IntoResponse;

use crate::auth::{self, Auth};
use crate::error::AppResult;
use crate::events::Event;
use crate::state::AppState;

/// How often an open socket re-checks that its session is still live.
const REVALIDATE_EVERY: Duration = Duration::from_secs(30);

pub async fn events(
    State(state): State<AppState>,
    Auth(id): Auth,
    ws: WebSocketUpgrade,
) -> AppResult<impl IntoResponse> {
    // `Auth` has already rejected unauthenticated and MFA-pending sessions, so
    // by this point the upgrade is safe to accept.
    let session_id = id.session_id.clone();
    let project_scope = id.user_id;
    Ok(ws.on_upgrade(move |socket| run(socket, state, session_id, project_scope)))
}

async fn run(mut socket: WebSocket, state: AppState, session_id: String, _user_id: i64) {
    let mut rx = state.bus.subscribe();
    let mut revalidate = tokio::time::interval(REVALIDATE_EVERY);
    revalidate.tick().await; // the first tick completes immediately

    // Tell the client what it is connected to; the UI uses this to show the
    // live indicator and to seed the status bar.
    let hello = serde_json::json!({
        "type": "hello",
        "uptime_secs": state.uptime_secs(),
        "revalidate_secs": REVALIDATE_EVERY.as_secs(),
    });
    if socket
        .send(Message::Text(hello.to_string().into()))
        .await
        .is_err()
    {
        return;
    }

    loop {
        tokio::select! {
            // Server-side events fan out to every subscriber.
            received = rx.recv() => {
                match received {
                    Ok(ev) => {
                        // A revocation notice for *this* session closes it now
                        // rather than waiting for the next revalidation tick.
                        if let Event::SessionRevoked { session_id: ref revoked } = ev {
                            if *revoked == session_id {
                                let _ = socket.send(Message::Text(
                                    serde_json::json!({
                                        "type": "session_revoked",
                                        "reason": "this session was revoked"
                                    }).to_string().into(),
                                )).await;
                                let _ = socket.send(Message::Close(None)).await;
                                return;
                            }
                        }
                        let payload = match serde_json::to_string(&ev) {
                            Ok(p) => p,
                            Err(_) => continue,
                        };
                        if socket.send(Message::Text(payload.into())).await.is_err() {
                            return;
                        }
                    }
                    // A slow client missed events. Say so instead of silently
                    // showing a stale view, so the UI can refetch.
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        let warn = serde_json::json!({
                            "type": "lagged",
                            "skipped": skipped,
                            "note": "events were dropped; refresh the current view"
                        });
                        if socket.send(Message::Text(warn.to_string().into())).await.is_err() {
                            return;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                }
            }

            // Long-lived connections must not outlive their session.
            _ = revalidate.tick() => {
                if !auth::session_is_live(&state.pool, &session_id).await {
                    let _ = socket.send(Message::Text(
                        serde_json::json!({
                            "type": "session_expired",
                            "reason": "the session backing this connection is no longer valid"
                        }).to_string().into(),
                    )).await;
                    let _ = socket.send(Message::Close(None)).await;
                    return;
                }
                // Doubles as a keepalive through the reverse proxy.
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                    return;
                }
            }

            // The client is read-only: it may send pings and close frames, and
            // nothing it sends is treated as a command.
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => return,
                    Some(Err(_)) => return,
                    Some(Ok(_)) => { /* ignored by design */ }
                }
            }
        }
    }
}
