use connect_hub_domain::{ErrorBody, PasswordRotationRequest};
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

pub async fn rotate_password(input: &PasswordRotationRequest) -> Result<(), String> {
    let response = Request::post(&path("/auth/password"))
        .json(input)
        .map_err(|_| "Не удалось отправить запрос.".to_owned())?
        .send()
        .await
        .map_err(|_| "Нет связи с панелью. Проверьте, действует ли новый пароль.".to_owned())?;
    match response.status() {
        204 => Ok(()),
        400 => Err("Выберите другой пароль длиной от 12 до 1024 байт.".into()),
        401 => Err("Не удалось подтвердить текущий пароль или сеанс.".into()),
        429 => Err("Слишком много попыток. Повторите через минуту.".into()),
        _ => Err("Не удалось подтвердить смену пароля.".into()),
    }
}
