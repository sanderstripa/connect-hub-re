use connect_hub_domain::ErrorBody;
use gloo_net::http::{Request, Response};
use serde::{Serialize, de::DeserializeOwned};

fn path(endpoint: &str) -> String {
    format!("/api/v1{endpoint}")
}
async fn check(response: Response) -> Result<Response, String> {
    if response.ok() {
        return Ok(response);
    }
    let status = response.status();
    Err(response
        .json::<ErrorBody>()
        .await
        .map(|b| b.error)
        .unwrap_or_else(|_| format!("HTTP {status}")))
}
pub async fn get<T: DeserializeOwned>(endpoint: &str) -> Result<T, String> {
    check(
        Request::get(&path(endpoint))
            .send()
            .await
            .map_err(|e| e.to_string())?,
    )
    .await?
    .json()
    .await
    .map_err(|e| e.to_string())
}
pub async fn post<T: DeserializeOwned, B: Serialize>(
    endpoint: &str,
    input: &B,
) -> Result<T, String> {
    check(
        Request::post(&path(endpoint))
            .json(input)
            .map_err(|e| e.to_string())?
            .send()
            .await
            .map_err(|e| e.to_string())?,
    )
    .await?
    .json()
    .await
    .map_err(|e| e.to_string())
}
pub async fn put<T: DeserializeOwned, B: Serialize>(
    endpoint: &str,
    input: &B,
) -> Result<T, String> {
    check(
        Request::put(&path(endpoint))
            .json(input)
            .map_err(|e| e.to_string())?
            .send()
            .await
            .map_err(|e| e.to_string())?,
    )
    .await?
    .json()
    .await
    .map_err(|e| e.to_string())
}
pub async fn delete(endpoint: &str) -> Result<(), String> {
    check(
        Request::delete(&path(endpoint))
            .send()
            .await
            .map_err(|e| e.to_string())?,
    )
    .await?;
    Ok(())
}
pub async fn logout() -> Result<(), String> {
    check(
        Request::post(&path("/auth/logout"))
            .send()
            .await
            .map_err(|e| e.to_string())?,
    )
    .await?;
    Ok(())
}
