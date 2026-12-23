//! Real Chromium/WebDriver end-to-end UI test. All traffic stays on loopback.
use connect_hub_server::{auth, data, http};
use serde_json::{Value, json};
use std::{path::PathBuf, process::Stdio, time::Duration};
use tokio::{
    net::TcpListener,
    process::{Child, Command},
    time::{sleep, timeout},
};

const PASSWORD: &str = "browser-fixture-password";
const WEB_ELEMENT: &str = "element-6066-11e4-a52e-4f735466cecf";
async fn webdriver(
    base: &str,
    method: &str,
    path: &str,
    payload: Option<Value>,
) -> Result<Value, String> {
    let mut command = Command::new("curl");
    let max_time = if method == "POST" && path == "/session" {
        "30"
    } else {
        "8"
    };
    command
        .args([
            "--noproxy",
            "*",
            "--silent",
            "--show-error",
            "--max-time",
            max_time,
            "--fail-with-body",
            "-X",
            method,
        ])
        .arg(format!("{base}{path}"))
        .kill_on_drop(true);
    if let Some(payload) = payload {
        command
            .args(["-H", "Content-Type: application/json", "--data-binary"])
            .arg(payload.to_string());
    }
    let output = command.output().await.map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "WebDriver {method} {path}: {}: {} {}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let value: Value = serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
    Ok(value.get("value").cloned().unwrap_or(Value::Null))
}
struct Browser {
    base: String,
    session: String,
    driver: Child,
}
impl Browser {
    async fn start(driver_path: PathBuf, profile: PathBuf) -> anyhow::Result<Self> {
        let port = std::net::TcpListener::bind("127.0.0.1:0")?
            .local_addr()?
            .port();
        let base = format!("http://127.0.0.1:{port}");
        let driver = Command::new(driver_path)
            .arg(format!("--port={port}"))
            .arg("--allowed-ips=127.0.0.1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let mut ready = false;
        for _ in 0..50 {
            if webdriver(&base, "GET", "/status", None)
                .await
                .is_ok_and(|v| v["ready"] == true)
            {
                ready = true;
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
        anyhow::ensure!(ready, "WebDriver did not become ready");
        let session=webdriver(&base,"POST","/session",Some(json!({"capabilities":{"alwaysMatch":{"browserName":"chrome","goog:chromeOptions":{"args":["--headless=new","--no-sandbox","--disable-dev-shm-usage", "--window-size=1280,900",format!("--user-data-dir={}",profile.display())]}}}}))).await.map_err(anyhow::Error::msg)?;
        let session = session["sessionId"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("no WebDriver session ID"))?
            .to_owned();
        Ok(Self {
            base,
            session,
            driver,
        })
    }
    async fn request(
        &self,
        method: &str,
        path: &str,
        payload: Option<Value>,
    ) -> Result<Value, String> {
        webdriver(
            &self.base,
            method,
            &format!("/session/{}{path}", self.session),
            payload,
        )
        .await
    }
    async fn element(&self, using: &str, value: &str) -> String {
        for _ in 0..80 {
            if let Ok(result) = self
                .request(
                    "POST",
                    "/element",
                    Some(json!({"using":using,"value":value})),
                )
                .await
            {
                if let Some(id) = result[WEB_ELEMENT].as_str() {
                    return id.to_owned();
                }
            }
            sleep(Duration::from_millis(100)).await;
        }
        panic!("UI element not found: {using} {value}")
    }
    async fn click(&self, using: &str, value: &str) {
        let id = self.element(using, value).await;
        self.request("POST", &format!("/element/{id}/click"), Some(json!({})))
            .await
            .unwrap();
    }
    async fn type_text(&self, selector: &str, value: &str) {
        let id = self.element("css selector", selector).await;
        self.request(
            "POST",
            &format!("/element/{id}/value"),
            Some(json!({"text":value})),
        )
        .await
        .unwrap();
    }
    async fn close(mut self) {
        let _ = self.request("DELETE", "", None).await;
        let _ = self.driver.kill().await;
    }
}

#[tokio::test]
#[ignore = "requires built WASM assets, Chrome and WebDriver"]
async fn login_create_connection_and_client_logout_in_real_browser() {
    timeout(Duration::from_secs(150), async {
        let dir = tempfile::tempdir().unwrap();
        let db = data::open(&dir.path().join("browser.sqlite"))
            .await
            .unwrap();
        auth::create_admin(&db, "admin", PASSWORD.into())
            .await
            .unwrap();
        let assets =
            PathBuf::from(std::env::var_os("CONNECT_HUB_TEST_UI_DIR").expect("set asset path"));
        assert!(assets.join("index.html").is_file());
        let driver = PathBuf::from(
            std::env::var_os("CONNECT_HUB_BROWSER_DRIVER").expect("set chromedriver path"),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let app = http::router(
            http::AppState::new(db.clone(), origin.clone())
                .await
                .unwrap(),
            Some(assets),
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let browser = Browser::start(driver, dir.path().join("chrome-profile"))
            .await
            .unwrap();
        browser
            .request("POST", "/url", Some(json!({"url":origin})))
            .await
            .unwrap();
        browser
            .type_text("input[autocomplete=username]", "admin")
            .await;
        browser
            .type_text("input[autocomplete=current-password]", PASSWORD)
            .await;
        browser
            .click("css selector", "form.login button.primary")
            .await;
        browser.click("xpath", "//button[normalize-space(.)='Безопасность']").await;
        browser.element("xpath","//h2[normalize-space(.)='SSH-мониторинг и Fail2ban']").await;
        browser.element("css selector","[data-security-state=unavailable]").await;
        browser.click("xpath", "//button[normalize-space(.)='Сеть']").await;
        browser.element("xpath", "//h2[normalize-space(.)='Маршруты по умолчанию']").await;
        browser.element("xpath", "//h2[normalize-space(.)='Системные DNS-серверы']").await;
        browser.element("xpath", "//h2[normalize-space(.)='Маршрутизация и DNS Xray']").await;
        browser.element("css selector","[data-private-tunnel-unconfigured=true]").await;
        browser.type_text("fieldset:not([disabled]) textarea[name=xray-route-rules]","reject domain browser.fixture.invalid").await;
        browser.type_text("fieldset:not([disabled]) textarea[name=xray-dns-servers]","192.0.2.53:53").await;
        browser.click("xpath","//button[normalize-space(.)='Сохранить политику Xray']").await;
        browser.element("xpath","//p[@role='status' and contains(.,'Правила вступят в силу')]").await;

        browser.element("xpath", "//li[strong[normalize-space(.)='Xray Core'] and contains(.,'Не настроено')]").await;
        browser.click("xpath", "//button[normalize-space(.)='Обновить']").await;
        browser.element("xpath", "//h2[normalize-space(.)='Локальные сетевые компоненты']").await;
        browser.element("css selector", "[data-published-export-unavailable=true]").await;
        browser.element("css selector", "[data-saved-subscriptions-empty=true]").await;
        browser.type_text("fieldset:not([disabled]) input[name=node-name]", "Browser fixture").await;
        browser.type_text("input[name=node-host]", "browser-fixture.invalid").await;
        browser.type_text("input[name=node-port]", "9443").await;
        browser.click("xpath", "//button[normalize-space(.)='Сохранить узел']").await;
        browser.element("xpath", "//li[strong[normalize-space(.)='Browser fixture'] and contains(.,'browser-fixture.invalid:9443')]").await;
        browser.element("xpath","//summary[normalize-space(.)='Удалённое управление узлом']").await;
        browser.click("xpath", "//li[strong[normalize-space(.)='Browser fixture']]//button[normalize-space(.)='Состояние']").await;
        browser.element("xpath", "//h3[contains(.,'Browser fixture') and contains(.,'Не сопряжён')]").await;
        browser.request("POST", "/refresh", Some(json!({}))).await.unwrap();
        browser.click("xpath", "//button[normalize-space(.)='Сеть']").await;
        browser.element("xpath", "//li[strong[normalize-space(.)='Browser fixture'] and contains(.,'browser-fixture.invalid:9443')]").await;

        browser.click("xpath", "//button[normalize-space(.)='Настройки']").await;
        browser.element("xpath", "//h1[normalize-space(.)='Настройки']").await;
        browser.element("xpath", "//section[@aria-labelledby='account-heading']//strong[normalize-space(.)='admin']").await;
        browser.click("xpath", "//button[normalize-space(.)='Проверить версии']").await;
        browser.element("css selector", "[data-component=connect-hub-re]").await;
        browser.click("xpath", "//button[normalize-space(.)='Проверить план APT']").await;
        browser.element("css selector", "[data-os-plan]").await;
        browser.click("xpath","//summary[normalize-space(.)='Действия администратора Debian 13']").await;
        for action in ["refresh","security-direct","upgrade-direct","upgrade-with-dependencies"] {
            browser.element("xpath",&format!("//code[normalize-space(.)='/usr/lib/connect-hub-re/connect-hub os-maintenance {action}']")).await;
        }
        browser.click("xpath","//summary[normalize-space(.)='Действия администратора Debian 13']").await;
        browser.click("xpath", "//button[normalize-space(.)='Проверить сертификат']").await;
        browser.element("css selector", "[data-https-status=not_configured]").await;

        browser.click("xpath", "//button[normalize-space(.)='Светлая тема']").await;
        browser.element("xpath", "//button[normalize-space(.)='Светлая тема' and @aria-pressed='true']").await;
        browser.element("css selector", "main.app:not(.dark)").await;
        browser.request("POST", "/refresh", Some(json!({}))).await.unwrap();
        browser.click("xpath", "//button[normalize-space(.)='Настройки']").await;
        browser.element("xpath", "//button[normalize-space(.)='Светлая тема' and @aria-pressed='true']").await;
        browser.element("css selector", "main.app:not(.dark)").await;
        browser.click("xpath", "//button[normalize-space(.)='Тёмная тема']").await;
        browser.element("css selector", "main.app.dark").await;
        browser.click("xpath", "//button[normalize-space(.)='Главная']").await;
        browser.element("xpath","//strong[normalize-space(.)='Исполняемый файл не задан']").await;
        browser.element("css selector", "[data-host-metric=memory]").await;
        browser.element("css selector", "[data-xray-usage-empty=true]").await;
        browser.element("xpath", "//p[normalize-space(.)='Нет сохранённых измерений.']").await;
        browser.element("xpath", "//dd[@data-host-metric='memory' and contains(.,'ГиБ')]").await;
        browser.element("css selector", "[data-host-history=memory] path.history-values[d]").await;

        browser.element("xpath","//h2[normalize-space(.)='Sudoku Core']").await;
        browser.element("xpath","//h2[normalize-space(.)='MTProto · Telemt']").await;
        browser.element("xpath","//h2[normalize-space(.)='TUIC Core']").await;
        browser.element("xpath","//button[normalize-space(.)='Запустить' and @disabled]").await;
        browser
            .click("xpath", "//button[normalize-space(.)='Подключения']")
            .await;
        browser
            .click(
                "xpath",
                "//button[normalize-space(.)='Создать подключение']",
            )
            .await;
        browser
            .type_text(".modal input[required]", "Browser connection")
            .await;
        browser.click("css selector", ".modal button.primary").await;
        browser
            .click("xpath", "//button[normalize-space(.)='Создать клиента']")
            .await;
        browser
            .type_text(".modal input[required]", "Browser device")
            .await;
        browser.click("css selector", ".modal button.primary").await;
        browser
            .element("xpath", "//strong[normalize-space(.)='Browser device']")
            .await;
        let connections = data::list_connections(&db).await.unwrap();
        assert_eq!(connections.len(), 1);
        assert_eq!(connections[0].config.name, "Browser connection");
        let clients = data::list_clients(&db, &connections[0].id).await.unwrap();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].config.name, "Browser device");
        // A real MTProto configuration, native generated secret and private Telegram link.
        browser.click("xpath","//button[normalize-space(.)='Создать подключение']").await;
        browser.type_text(".modal input[required]","Browser telegram").await;
        browser.click("css selector",".modal select option[value=mtproto]").await;
        browser.click("xpath","//button[normalize-space(.)='Шаблон MTProto']").await;
        browser.click("css selector",".modal input[type=checkbox]").await;
        browser.click("css selector",".modal button.primary").await;
        browser.click("xpath","//button[contains(@class,'connection-select')][strong[normalize-space(.)='Browser telegram']]").await;
        browser.click("xpath","//button[normalize-space(.)='Создать клиента']").await;
        browser.type_text(".modal input[required]","Telegram browser device").await;
        browser.click("xpath","//button[normalize-space(.)='Создать секрет MTProto']").await;
        let credentials=browser.element("css selector",".modal textarea").await;
        let mut generated=false;
        for _ in 0..80{
            let value=browser.request("GET",&format!("/element/{credentials}/property/value"),None).await.unwrap();
            if value.as_str().and_then(|v|serde_json::from_str::<Value>(v).ok()).and_then(|v|v.get("secret").and_then(Value::as_str).map(str::to_owned)).is_some_and(|s|s.len()==32){generated=true;break;}
            sleep(Duration::from_millis(100)).await;
        }
        assert!(generated,"MTProto secret was not generated in the browser");
        browser.click("css selector",".modal button.primary").await;
        browser.element("xpath","//strong[normalize-space(.)='Telegram browser device']").await;
        browser.click("xpath","//button[normalize-space(.)='Профиль']").await;
        browser.type_text(".modal input[required]","127.0.0.1").await;
        browser.click("xpath","//button[normalize-space(.)='Сформировать ссылку']").await;
        let link=browser.element("css selector",".modal textarea[readonly]").await;
        let value=browser.request("GET",&format!("/element/{link}/property/value"),None).await.unwrap();
        assert!(value.as_str().is_some_and(|s|s.starts_with("tg://proxy?server=127.0.0.1&port=443&secret=ee")));
        browser.click("xpath","//button[normalize-space(.)='Закрыть']").await;
        // TUIC client credential generation and TLS-safe profile in the real UI.
        browser.click("xpath","//button[normalize-space(.)='Создать подключение']").await;
        browser.type_text(".modal input[required]","Browser TUIC").await;
        browser.click("css selector",".modal select option[value=tuic]").await;
        browser.click("xpath","//button[normalize-space(.)='Шаблон TUIC']").await;
        browser.click("css selector",".modal input[type=checkbox]").await;
        browser.click("css selector",".modal button.primary").await;
        browser.click("xpath","//button[contains(@class,'connection-select')][strong[normalize-space(.)='Browser TUIC']]").await;
        browser.click("xpath","//button[normalize-space(.)='Создать клиента']").await;
        browser.type_text(".modal input[required]","TUIC browser device").await;
        browser.click("xpath","//button[normalize-space(.)='Создать UUID и пароль TUIC']").await;
        let credentials=browser.element("css selector",".modal textarea").await;
        let mut generated=false;
        for _ in 0..80{
            let value=browser.request("GET",&format!("/element/{credentials}/property/value"),None).await.unwrap();
            if value.as_str().and_then(|v|serde_json::from_str::<Value>(v).ok()).is_some_and(|v|v["uuid"].as_str().is_some_and(|s|s.len()==36)&&v["password"].as_str().is_some_and(|s|s.len()==64)){
                generated=true;break;
            }
            sleep(Duration::from_millis(100)).await;
        }
        assert!(generated,"TUIC UUID and password were not generated");
        browser.click("css selector",".modal button.primary").await;
        browser.element("xpath","//strong[normalize-space(.)='TUIC browser device']").await;
        browser.click("xpath","//button[normalize-space(.)='Профиль']").await;
        browser.type_text(".modal input[required]","127.0.0.1").await;
        browser.click("xpath","//button[normalize-space(.)='Сформировать профиль']").await;
        let link=browser.element("css selector",".modal textarea[readonly]").await;
        let value=browser.request("GET",&format!("/element/{link}/property/value"),None).await.unwrap();
        assert!(value.as_str().is_some_and(|s|s.starts_with("tuic://")&&s.contains("@127.0.0.1:443?")&&s.contains("allow_insecure=0")));
        browser.click("xpath","//button[normalize-space(.)='Закрыть']").await;
        // A real browser renders an export QR from the Rust API, not an
        // external QR image service. Inspect only dimensions, not secret pixels.
        browser.click("xpath","//button[normalize-space(.)='Экспорт']").await;
        browser.type_text(".modal input[required]","127.0.0.1").await;
        browser.click("css selector",".modal select option[value=qr]").await;
        browser.click("xpath","//button[normalize-space(.)='Сформировать экспорт']").await;
        let img=browser.element("css selector",".modal img.export-qr").await;
        let mut loaded=false;
        for _ in 0..80{
            let width=browser.request("GET",&format!("/element/{img}/property/naturalWidth"),None).await.unwrap();
            if width.as_u64().is_some_and(|w|w>20){loaded=true;break;}
            sleep(Duration::from_millis(100)).await;
        }
        assert!(loaded,"native QR image failed to render");
        browser.click("xpath","//button[normalize-space(.)='Закрыть']").await;
        // Hysteria2 client credential generation and TLS-safe profile in the real UI.
        browser.click("xpath","//button[normalize-space(.)='Создать подключение']").await;
        browser.type_text(".modal input[required]","Browser Hysteria2").await;
        browser.click("css selector",".modal select option[value=hysteria2]").await;
        browser.click("xpath","//button[normalize-space(.)='Шаблон Hysteria2']").await;
        browser.click("css selector",".modal input[type=checkbox]").await;
        browser.click("css selector",".modal button.primary").await;
        browser.click("xpath","//button[contains(@class,'connection-select')][strong[normalize-space(.)='Browser Hysteria2']]").await;
        browser.click("xpath","//button[normalize-space(.)='Создать клиента']").await;
        browser.type_text(".modal input[required]","Hysteria2 browser device").await;
        browser.click("xpath","//button[normalize-space(.)='Создать токен Hysteria2']").await;
        let credentials=browser.element("css selector",".modal textarea").await;
        let mut generated=false;
        for _ in 0..80{
            let value=browser.request("GET",&format!("/element/{credentials}/property/value"),None).await.unwrap();
            if value.as_str().and_then(|v|serde_json::from_str::<Value>(v).ok()).is_some_and(|v|v["auth"].as_str().is_some_and(|s|s.len()==64)){
                generated=true;break;
            }
            sleep(Duration::from_millis(100)).await;
        }
        assert!(generated,"Hysteria2 token were not generated");
        browser.click("css selector",".modal button.primary").await;
        browser.element("xpath","//strong[normalize-space(.)='Hysteria2 browser device']").await;
        browser.click("xpath","//button[normalize-space(.)='Профиль']").await;
        browser.type_text(".modal input[required]","127.0.0.1").await;
        browser.click("xpath","//button[normalize-space(.)='Сформировать профиль']").await;
        let link=browser.element("css selector",".modal textarea[readonly]").await;
        let value=browser.request("GET",&format!("/element/{link}/property/value"),None).await.unwrap();
        assert!(value.as_str().is_some_and(|s|s.starts_with("hysteria2://")&&s.contains("@127.0.0.1:443/?")&&s.contains("insecure=0")));
        browser.click("xpath","//button[normalize-space(.)='Закрыть']").await;
        // Independent AWG key/config generation and profile in a real browser.
        browser.click("xpath","//button[normalize-space(.)='Создать подключение']").await;
        browser.type_text(".modal input[required]","Browser AWG").await;
        browser.click("css selector",".modal select option[value=amneziawg]").await;
        browser.click("xpath","//button[normalize-space(.)='Создать настройки AmneziaWG']").await;
        let settings=browser.element("css selector",".modal textarea").await;
        let mut generated=false;
        for _ in 0..80{
            let value=browser.request("GET",&format!("/element/{settings}/property/value"),None).await.unwrap();
            if value.as_str().and_then(|v|serde_json::from_str::<Value>(v).ok()).is_some_and(|v|v["server_private_key"].as_str().is_some_and(|s|s.len()==44)&&v["obfuscation"]["random_trailers"]==true){generated=true;break;}
            sleep(Duration::from_millis(100)).await;
        }
        assert!(generated,"AWG server configuration was not generated");
        browser.click("css selector",".modal input[type=checkbox]").await;
        browser.click("css selector",".modal button.primary").await;
        browser.click("xpath","//button[contains(@class,'connection-select')][strong[normalize-space(.)='Browser AWG']]").await;
        browser.click("xpath","//button[normalize-space(.)='Создать клиента']").await;
        browser.type_text(".modal input[required]","AWG browser device").await;
        browser.click("xpath","//button[normalize-space(.)='Создать ключи AmneziaWG']").await;
        let keys=browser.element("css selector",".modal textarea").await;
        let mut generated=false;
        for _ in 0..80{
            let value=browser.request("GET",&format!("/element/{keys}/property/value"),None).await.unwrap();
            if value.as_str().and_then(|v|serde_json::from_str::<Value>(v).ok()).is_some_and(|v|v["private_key"].as_str().is_some_and(|s|s.len()==44)&&v["address"]=="10.77.0.2"){generated=true;break;}
            sleep(Duration::from_millis(100)).await;
        }
        assert!(generated,"AWG peer credentials were not generated");
        browser.click("css selector",".modal button.primary").await;
        browser.element("xpath","//strong[normalize-space(.)='AWG browser device']").await;
        browser.click("xpath","//button[normalize-space(.)='Профиль']").await;
        browser.type_text(".modal input[required]","198.18.0.1").await;
        browser.click("xpath","//button[normalize-space(.)='Сформировать профиль']").await;
        let config=browser.element("css selector",".modal textarea[readonly]").await;
        let value=browser.request("GET",&format!("/element/{config}/property/value"),None).await.unwrap();
        assert!(value.as_str().is_some_and(|s|s.contains("Endpoint = 198.18.0.1:443")&&s.contains("AllowedIPs = 10.77.0.0/24")&&s.contains("RandomTrailers = true")));
        browser.click("xpath","//button[normalize-space(.)='Закрыть']").await;
        // Independent WG key/config generation and profile in a real browser.
        browser.click("xpath","//button[normalize-space(.)='Создать подключение']").await;
        browser.type_text(".modal input[required]","Browser WG").await;
        browser.click("css selector",".modal select option[value=wireguard]").await;
        browser.click("xpath","//button[normalize-space(.)='Создать настройки WireGuard']").await;
        let settings=browser.element("css selector",".modal textarea").await;
        let mut generated=false;
        for _ in 0..80{
            let value=browser.request("GET",&format!("/element/{settings}/property/value"),None).await.unwrap();
            if value.as_str().and_then(|v|serde_json::from_str::<Value>(v).ok()).is_some_and(|v|v["server_private_key"].as_str().is_some_and(|s|s.len()==44)&&v.get("obfuscation").is_none()){generated=true;break;}
            sleep(Duration::from_millis(100)).await;
        }
        assert!(generated,"WG server configuration was not generated");
        browser.click("css selector",".modal input[type=checkbox]").await;
        browser.click("css selector",".modal button.primary").await;
        browser.click("xpath","//button[contains(@class,'connection-select')][strong[normalize-space(.)='Browser WG']]").await;
        browser.click("xpath","//button[normalize-space(.)='Создать клиента']").await;
        browser.type_text(".modal input[required]","WG browser device").await;
        browser.click("xpath","//button[normalize-space(.)='Создать ключи WireGuard']").await;
        let keys=browser.element("css selector",".modal textarea").await;
        let mut generated=false;
        for _ in 0..80{
            let value=browser.request("GET",&format!("/element/{keys}/property/value"),None).await.unwrap();
            if value.as_str().and_then(|v|serde_json::from_str::<Value>(v).ok()).is_some_and(|v|v["private_key"].as_str().is_some_and(|s|s.len()==44)&&v["address"]=="10.78.0.2"){generated=true;break;}
            sleep(Duration::from_millis(100)).await;
        }
        assert!(generated,"WG peer credentials were not generated");
        browser.click("css selector",".modal button.primary").await;
        browser.element("xpath","//strong[normalize-space(.)='WG browser device']").await;
        browser.click("xpath","//button[normalize-space(.)='Профиль']").await;
        browser.type_text(".modal input[required]","198.18.0.1").await;
        browser.click("xpath","//button[normalize-space(.)='Сформировать профиль']").await;
        let config=browser.element("css selector",".modal textarea[readonly]").await;
        let value=browser.request("GET",&format!("/element/{config}/property/value"),None).await.unwrap();
        assert!(value.as_str().is_some_and(|s|s.contains("Endpoint = 198.18.0.1:443")&&s.contains("AllowedIPs = 10.78.0.0/24")&&!s.contains("RandomTrailers")&&!s.contains("H1 =")));
        browser.click("xpath","//button[normalize-space(.)='Закрыть']").await;
        // A device-generated public key only is enrolled without transmitting its private key.
        let local=connect_hub_server::awg::generate_credentials().unwrap();
        browser.click("xpath","//button[normalize-space(.)='Создать клиента']").await;
        browser.type_text(".modal input[required]","WG public-only device").await;
        let credentials=browser.element("css selector",".modal textarea").await;
        browser.request("POST",&format!("/element/{credentials}/clear"),Some(json!({}))).await.unwrap();
        browser.type_text(".modal textarea",&json!({"public_key":local.public_key,"address":"10.78.0.3"}).to_string()).await;
        browser.click("css selector",".modal button.primary").await;
        browser.element("xpath","//strong[normalize-space(.)='WG public-only device']").await;
        browser.click("xpath","//div[contains(@class,'client-row')][.//strong[normalize-space(.)='WG public-only device']]//button[normalize-space(.)='Параметры']").await;
        browser.type_text(".modal input[required]","198.18.0.1").await;
        browser.click("xpath","//button[normalize-space(.)='Получить параметры']").await;
        let config=browser.element("css selector",".modal textarea[readonly]").await;
        let value=browser.request("GET",&format!("/element/{config}/property/value"),None).await.unwrap();
        assert!(value.as_str().is_some_and(|s|s.contains("Address = 10.78.0.3/32")&&s.contains("AllowedIPs = 10.78.0.0/24")&&!s.contains("PrivateKey")&&!s.contains("PresharedKey")&&!s.contains(&local.private_key)));
        browser.click("xpath","//button[normalize-space(.)='Закрыть']").await;
        // Native fixed forwarding template and stored configuration.
        browser.click("xpath","//button[normalize-space(.)='Создать подключение']").await;
        browser.type_text(".modal input[required]","Browser DokodemoDoor").await;
        browser.click("css selector",".modal select option[value=dokodemo-door]").await;
        browser.click("xpath","//button[normalize-space(.)='Шаблон DokodemoDoor']").await;
        browser.click("css selector",".modal button.primary").await;
        browser.element("xpath","//strong[normalize-space(.)='Browser DokodemoDoor']").await;
        let connections=data::list_connections(&db).await.unwrap();
        let f=connections.iter().find(|r|r.config.name=="Browser DokodemoDoor").unwrap();
        assert_eq!(f.config.settings["network"],"tcp,udp");assert_eq!(f.config.settings["address"],"127.0.0.1");
        browser
            .click("xpath", "//button[normalize-space(.)='Выйти']")
            .await;
        browser.element("css selector", "form.login").await;
        // Log back in, rotate the generated fixture password from Settings,
        // then verify sign-out, rejection of the old password and fresh login.
        const ROTATED: &str = "browser-fixture-rotated-password";
        browser.type_text("form.login input[autocomplete=username]", "admin").await;
        browser.type_text("form.login input[autocomplete=current-password]", PASSWORD).await;
        browser.click("css selector", "form.login button.primary").await;
        browser.click("xpath", "//button[normalize-space(.)='Настройки']").await;
        browser.type_text("input[name=rotation-current]", PASSWORD).await;
        browser.type_text("input[name=rotation-new]", ROTATED).await;
        browser.type_text("input[name=rotation-confirmation]", "mismatched-fixture-password").await;
        browser.click("xpath", "//button[normalize-space(.)='Сменить пароль']").await;
        browser.element("xpath", "//p[@role='alert' and normalize-space(.)='Новые пароли не совпадают.']").await;
        let confirm = browser.element("css selector", "input[name=rotation-confirmation]").await;
        browser.request("POST", &format!("/element/{confirm}/clear"), Some(json!({}))).await.unwrap();
        browser.type_text("input[name=rotation-confirmation]", ROTATED).await;
        browser.click("xpath", "//button[normalize-space(.)='Сменить пароль']").await;
        browser.element("xpath", "//p[@role='status' and contains(.,'Пароль изменён')]").await;
        browser.type_text("form.login input[autocomplete=username]", "admin").await;
        browser.type_text("form.login input[autocomplete=current-password]", PASSWORD).await;
        browser.click("css selector", "form.login button.primary").await;
        browser.element("xpath", "//form[contains(@class,'login')]//p[@role='alert' and normalize-space(.)!='']").await;
        browser.type_text("form.login input[autocomplete=current-password]", ROTATED).await;
        browser.click("css selector", "form.login button.primary").await;
        browser.element("xpath", "//h1[normalize-space(.)='Главная']").await;
        println!("Browser password rotation: mismatch blocked, old session closed, old password refused, new login verified");
        browser.close().await;
        server.abort();
    })
    .await
    .unwrap();
}
