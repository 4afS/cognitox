//! Changing a sign-in email address in a pool that verifies it first
//! (`AttributesRequireVerificationBeforeUpdate`), reading the codes from the
//! verification outbox as an end-to-end test would.

mod common;

use std::path::PathBuf;

use cognitox::storage::Storage;
use common::TestClient;
use serde_json::{Value, json};

const PASSWORD: &str = "Password123!";

struct Emulator {
    client: TestClient,
    outbox: PathBuf,
    pool_id: String,
    client_id: String,
}

impl Drop for Emulator {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.outbox);
    }
}

impl Emulator {
    async fn start() -> Self {
        let outbox =
            std::env::temp_dir().join(format!("cognitox-outbox-{}.jsonl", uuid::Uuid::new_v4()));
        Self::start_with_outbox(outbox).await
    }

    async fn start_with_outbox(outbox: PathBuf) -> Self {
        let client =
            TestClient::with_storage(Storage::new().with_verification_outbox(outbox.clone()));
        let pool = client
            .cognito_request(
                "CreateUserPool",
                json!({
                    "PoolName": "test",
                    "AliasAttributes": ["email"],
                    "AutoVerifiedAttributes": ["email"],
                    "UserAttributeUpdateSettings": {
                        "AttributesRequireVerificationBeforeUpdate": ["email"]
                    }
                }),
            )
            .await;
        let pool_id = pool["UserPool"]["Id"].as_str().unwrap().to_string();
        let app = client
            .cognito_request(
                "CreateUserPoolClient",
                json!({
                    "UserPoolId": pool_id,
                    "ClientName": "app",
                    "ExplicitAuthFlows": ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
                }),
            )
            .await;
        let client_id = app["UserPoolClient"]["ClientId"]
            .as_str()
            .unwrap()
            .to_string();
        Self {
            client,
            outbox,
            pool_id,
            client_id,
        }
    }

    /// Create a user with a verified address and return their access token.
    async fn user(&self, username: &str, email: &str) -> String {
        self.client
            .cognito_request(
                "AdminCreateUser",
                json!({
                    "UserPoolId": self.pool_id,
                    "Username": username,
                    "MessageAction": "SUPPRESS",
                    "UserAttributes": [
                        {"Name": "email", "Value": email},
                        {"Name": "email_verified", "Value": "true"}
                    ]
                }),
            )
            .await;
        self.client
            .cognito_request(
                "AdminSetUserPassword",
                json!({
                    "UserPoolId": self.pool_id,
                    "Username": username,
                    "Password": PASSWORD,
                    "Permanent": true
                }),
            )
            .await;
        let (_, body) = self.sign_in(username).await;
        body["AuthenticationResult"]["AccessToken"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn sign_in(&self, name: &str) -> (bool, Value) {
        let (status, body) = self
            .client
            .request(
                "InitiateAuth",
                json!({
                    "ClientId": self.client_id,
                    "AuthFlow": "USER_PASSWORD_AUTH",
                    "AuthParameters": {"USERNAME": name, "PASSWORD": PASSWORD}
                }),
            )
            .await;
        (status.is_success(), body)
    }

    async fn change_email(&self, token: &str, email: &str) -> Value {
        self.client
            .request(
                "UpdateUserAttributes",
                json!({
                    "AccessToken": token,
                    "UserAttributes": [{"Name": "email", "Value": email}]
                }),
            )
            .await
            .1
    }

    async fn resend(&self, token: &str) -> Value {
        self.client
            .cognito_request(
                "GetUserAttributeVerificationCode",
                json!({"AccessToken": token, "AttributeName": "email"}),
            )
            .await
    }

    /// The error type, or `None` when the code was accepted.
    async fn verify(&self, token: &str, code: &str) -> Option<String> {
        let (_, body) = self
            .client
            .request(
                "VerifyUserAttribute",
                json!({"AccessToken": token, "AttributeName": "email", "Code": code}),
            )
            .await;
        body["__type"].as_str().map(str::to_string)
    }

    async fn email(&self, token: &str) -> (String, String) {
        let user = self
            .client
            .cognito_request("GetUser", json!({"AccessToken": token}))
            .await;
        let attribute = |name: &str| {
            user["UserAttributes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|attribute| attribute["Name"] == name)
                .unwrap()["Value"]
                .as_str()
                .unwrap()
                .to_string()
        };
        (attribute("email"), attribute("email_verified"))
    }

    fn messages(&self) -> Vec<Value> {
        std::fs::read_to_string(&self.outbox)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn codes_for(&self, destination: &str) -> Vec<String> {
        self.messages()
            .iter()
            .filter(|message| message["destination"] == destination)
            .map(|message| message["code"].as_str().unwrap().to_string())
            .collect()
    }
}

fn verified(email: &str) -> (String, String) {
    (email.to_string(), "true".to_string())
}

#[tokio::test]
async fn the_old_address_stays_in_use_until_the_new_one_is_verified() {
    let emulator = Emulator::start().await;
    let token = emulator.user("alice", "old@example.com").await;
    assert!(!emulator.outbox.exists());

    let body = emulator.change_email(&token, "new@example.com").await;
    assert_eq!(
        body["CodeDeliveryDetailsList"][0]["Destination"],
        "ne***@example.com"
    );
    assert_eq!(emulator.email(&token).await, verified("old@example.com"));
    assert!(emulator.sign_in("old@example.com").await.0);
    assert!(!emulator.sign_in("new@example.com").await.0);

    let messages = emulator.messages();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["userPoolId"], emulator.pool_id.as_str());
    assert_eq!(messages[0]["attributeName"], "email");
    assert!(messages[0]["sub"].is_string());
    assert!(messages[0]["expiresAt"].is_string());

    let code = emulator.codes_for("new@example.com").remove(0);
    assert_eq!(emulator.verify(&token, &code).await, None);
    assert_eq!(emulator.email(&token).await, verified("new@example.com"));
    assert!(!emulator.sign_in("old@example.com").await.0);
    assert!(emulator.sign_in("new@example.com").await.0);

    // The code was used up.
    assert!(emulator.verify(&token, &code).await.is_some());
}

#[tokio::test]
async fn a_resend_goes_to_the_pending_address_and_replaces_the_code() {
    let emulator = Emulator::start().await;
    let token = emulator.user("alice", "old@example.com").await;
    emulator.change_email(&token, "new@example.com").await;

    let body = emulator.resend(&token).await;
    assert_eq!(
        body["CodeDeliveryDetails"]["Destination"],
        "ne***@example.com"
    );
    assert!(emulator.codes_for("old@example.com").is_empty());
    let codes = emulator.codes_for("new@example.com");
    assert_eq!(codes.len(), 2);

    for rejected in ["000000", codes[0].as_str()] {
        assert_eq!(
            emulator.verify(&token, rejected).await.as_deref(),
            Some("CodeMismatchException")
        );
    }
    assert_eq!(emulator.email(&token).await, verified("old@example.com"));
    assert_eq!(emulator.verify(&token, &codes[1]).await, None);
    assert_eq!(emulator.email(&token).await, verified("new@example.com"));
}

#[tokio::test]
async fn resubmitting_the_current_address_changes_nothing() {
    let emulator = Emulator::start().await;
    let token = emulator.user("alice", "old@example.com").await;

    emulator.change_email(&token, "old@example.com").await;

    assert!(emulator.messages().is_empty());
    assert_eq!(emulator.email(&token).await, verified("old@example.com"));
}

#[tokio::test]
async fn an_address_taken_meanwhile_cannot_be_verified() {
    let emulator = Emulator::start().await;
    let token = emulator.user("alice", "old@example.com").await;
    emulator.change_email(&token, "new@example.com").await;
    let code = emulator.codes_for("new@example.com").remove(0);
    emulator.user("bob", "new@example.com").await;

    // A second try must not report success for the old address either.
    for _ in 0..2 {
        assert_eq!(
            emulator.verify(&token, &code).await.as_deref(),
            Some("AliasExistsException")
        );
    }
    assert_eq!(emulator.email(&token).await, verified("old@example.com"));
}

#[tokio::test]
async fn an_undeliverable_code_leaves_the_user_unchanged() {
    // A directory cannot be opened for appending.
    let emulator = Emulator::start_with_outbox(std::env::temp_dir()).await;
    let token = emulator.user("alice", "old@example.com").await;

    let body = emulator.change_email(&token, "new@example.com").await;

    assert_eq!(body["__type"], "CodeDeliveryFailureException");
    assert_eq!(emulator.email(&token).await, verified("old@example.com"));
}

#[cfg(unix)]
#[tokio::test]
async fn only_the_owner_can_read_the_outbox() {
    use std::os::unix::fs::PermissionsExt;

    let emulator = Emulator::start().await;
    let token = emulator.user("alice", "old@example.com").await;
    emulator.change_email(&token, "new@example.com").await;

    let mode = std::fs::metadata(&emulator.outbox)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}
