//! Verification outbox (`COGNITOX_VERIFICATION_OUTBOX_FILE`).
//!
//! cognitox sends no email or SMS. With an outbox configured, every code that
//! verifies an email address or phone number is appended to a file as one JSON
//! object per line, so end-to-end tests can read what the user would receive.

use std::{
    fs,
    io::Write,
    path::PathBuf,
    sync::{Mutex, PoisonError},
};

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::types::UserPoolId;

/// One delivered code. The destination is not masked: the reader stands in for
/// the recipient's mailbox.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationMessage<'a> {
    pub user_pool_id: &'a UserPoolId,
    pub sub: Uuid,
    pub attribute_name: &'a str,
    pub destination: &'a str,
    pub code: &'a str,
    pub expires_at: DateTime<Utc>,
}

pub struct VerificationOutbox {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl VerificationOutbox {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            write_lock: Mutex::new(()),
        }
    }

    /// Append a message. The file is created by the first one.
    pub fn deliver(&self, message: &VerificationMessage<'_>) -> Result<(), String> {
        let mut line = serde_json::to_vec(message)
            .map_err(|e| format!("Failed to encode verification message: {e}"))?;
        line.push(b'\n');

        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        let mut options = fs::OpenOptions::new();
        options.create(true).append(true);
        // The file holds usable codes, so only the owner may read it.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        // One write per line, so that a concurrent reader sees whole lines.
        options
            .open(&self.path)
            .and_then(|mut file| file.write_all(&line))
            .map_err(|e| format!("Failed to write verification outbox {:?}: {e}", self.path))
    }
}
