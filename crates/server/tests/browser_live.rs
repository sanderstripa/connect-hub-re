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
        for _ in 0..if value=="[data-update-check=true]:not([disabled])" {450} else {80} {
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
        // The real fixed/sticky panel header occupies the top of the viewport.
        // Scroll the actual control into a visible center position, then perform
        // a real WebDriver click (never a JavaScript click).
        self.request("POST","/execute/sync",Some(json!({"script":"arguments[0].scrollIntoView({block:'center',inline:'nearest',behavior:'instant'});","args":[{"element-6066-11e4-a52e-4f735466cecf":id.clone()}]}))).await.unwrap();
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
    async fn screenshot(&self,name:&str) {
        use base64::Engine;
        let Some(directory)=std::env::var_os("CONNECT_HUB_SETTINGS_SCREENSHOTS") else{return;};
        let directory=PathBuf::from(directory);
        std::fs::create_dir_all(&directory).unwrap();
        let data=self.request("GET","/screenshot",None).await.unwrap();
        let bytes=base64::engine::general_purpose::STANDARD.decode(data.as_str().unwrap()).unwrap();
        assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
        std::fs::write(directory.join(name),bytes).unwrap();
    }
    async fn close(mut self) {
        let _ = self.request("DELETE", "", None).await;
        let _ = self.driver.kill().await;
    }
}

#[tokio::test]
#[ignore = "requires built WASM assets, Chrome and WebDriver"]
async fn login_create_connection_and_client_logout_in_real_browser() {
    timeout(Duration::from_secs(240), async {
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
        browser.click("xpath", "//button[normalize-space(.)='Настройки']").await;
        browser.click("css selector","[data-settings-card=security]").await;
        browser.element("xpath","//h2[normalize-space(.)='SSH-мониторинг и Fail2ban']").await;
        browser.element("css selector","[data-security-state=unavailable]").await;
        browser.click("css selector","[data-settings-nav=network]").await;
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
        browser.click("css selector", "[data-settings-nav=subscriptions]").await;
        browser.element("css selector", "[data-published-export-unavailable=true]").await;
        browser.element("css selector", "[data-saved-subscriptions-empty=true]").await;
        browser.click("css selector", "[data-settings-nav=network]").await;
        browser.type_text("fieldset:not([disabled]) input[name=node-name]", "Browser fixture").await;
        browser.type_text("input[name=node-host]", "browser-fixture.invalid").await;
        browser.type_text("input[name=node-port]", "9443").await;
        browser.click("xpath", "//button[normalize-space(.)='Сохранить узел']").await;
        browser.element("xpath", "//li[strong[normalize-space(.)='Browser fixture'] and contains(.,'browser-fixture.invalid:9443')]").await;
        browser.element("xpath","//summary[normalize-space(.)='Удалённое управление узлом']").await;
        browser.element("css selector","[data-node-health=unpaired]").await;
        browser.element("css selector","[data-node-summary=true]").await;
        browser.type_text("input[name=node-search]","nonmatching-node").await;
        browser.element("xpath","//p[normalize-space(.)='Ничего не найдено']").await;
        let search_id=browser.element("css selector","input[name=node-search]").await;
        browser.request("POST",&format!("/element/{search_id}/clear"),Some(json!({}))).await.unwrap();
        browser.type_text("input[name=node-search]","Browser fixture").await;
        browser.element("css selector","[data-node-health=unpaired]").await;
        browser.click("xpath", "//li[strong[normalize-space(.)='Browser fixture']]//button[normalize-space(.)='Состояние']").await;
        browser.element("xpath", "//h3[contains(.,'Browser fixture') and contains(.,'Не сопряжён')]").await;
        browser.request("POST", "/refresh", Some(json!({}))).await.unwrap();
        browser.click("xpath","//button[normalize-space(.)='Настройки']").await;
        browser.click("css selector","[data-settings-card=network]").await;
        browser.element("xpath", "//li[strong[normalize-space(.)='Browser fixture'] and contains(.,'browser-fixture.invalid:9443')]").await;

        browser.click("xpath", "//button[normalize-space(.)='Настройки']").await;
        browser.element("xpath", "//h1[normalize-space(.)='Настройки']").await;
        let cards=browser.request("POST","/elements",Some(json!({"using":"css selector","value":"[data-settings-card]"}))).await.unwrap();
        assert_eq!(cards.as_array().unwrap().len(),13);
        let visible=browser.request("POST","/execute/sync",Some(json!({"script":"return [...document.querySelectorAll('[data-settings-card]')].every(e=>{const r=e.getBoundingClientRect();return r.top>=0&&r.bottom<=window.innerHeight&&r.left>=0&&r.right<=window.innerWidth});","args":[]}))).await.unwrap();
        assert_eq!(visible,true);
        browser.screenshot("settings-desktop-dark.png").await;
        // All 13 categories remain navigable; search maps actual settings to their section.
        browser.type_text("input[name=settings-search]","пароль").await;
        browser.element("css selector","[data-settings-card=account]").await;
        let mut matched=0;
        for _ in 0..20 {
            let filtered=browser.request("POST","/elements",Some(json!({"using":"css selector","value":"[data-settings-card]"}))).await.unwrap();
            matched=filtered.as_array().unwrap().len();
            if matched==1{break;}
            sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(matched,1);
        browser.click("css selector","[data-settings-card=account]").await;
        browser.element("xpath", "//section[@aria-labelledby='account-heading']//strong[normalize-space(.)='admin']").await;
        browser.element("css selector","[data-settings-nav=account][aria-current=page]").await;
        browser.click("xpath","//button[contains(.,'Все настройки')]").await;
        browser.element("css selector","[data-settings-card=panel]").await;
        browser.click("css selector","[data-settings-card=panel]").await;
        browser.element("css selector","[data-panel-settings=true]").await;
        browser.click("css selector","[data-settings-nav=migration]").await;
        browser.element("xpath","//h2[normalize-space(.)='Перенос данных Rust Edition']").await;
        browser.click("css selector","[data-settings-nav=integrations]").await;
        browser.element("css selector","[data-integrations-status=true]").await;
        browser.click("css selector","[data-settings-nav=cores]").await;
        browser.element("xpath","//h2[normalize-space(.)='Xray Core']").await;
        browser.element("xpath","//h2[normalize-space(.)='Sudoku Core']").await;
        browser.click("css selector","[data-settings-nav=labs]").await;
        browser.element("xpath","//h2[normalize-space(.)='Изолированные сетевые адаптеры']").await;
        browser.click("css selector","[data-settings-nav=about]").await;
        browser.element("xpath","//a[normalize-space(.)='Репозиторий GitHub']").await;
        browser.click("css selector","[data-settings-nav=data]").await;
        browser.element("css selector","[data-storage-status=true]").await;
        browser.element("css selector","[data-backups-state=unavailable]").await;
        browser.click("css selector","[data-settings-nav=maintenance]").await;
        browser.element("css selector","[data-open-updates=true]").await;
        browser.click("css selector","[data-open-updates=true]").await;
        browser.element("css selector","[data-update-check=true]").await;
        browser.click("xpath","//button[normalize-space(.)='Обзор']").await;
        browser.click("xpath","//button[normalize-space(.)='Обновления']").await;
        browser.element("xpath","//h1[normalize-space(.)='Обновления']").await;
        browser.element("css selector","[data-component=connect-hub-re]").await;
        browser.element("css selector","[data-component=geofiles]").await;
        browser.element("css selector","select[aria-label=\"Канал сетевых ядер\"] option[value=stable]").await;
        browser.element("css selector","select[aria-label=\"Канал сетевых ядер\"] option[value=preview]").await;
        browser.element("xpath","//h2[normalize-space(.)='Безопасность']").await;
        browser.element("xpath","//h2[normalize-space(.)='Операционная система']").await;
        browser.element("css selector","[data-update-check=true]:not([disabled])").await;
        browser.click("css selector","[data-update-check=true]").await;
        browser.element("css selector","[data-os-plan]").await;
        browser.element("xpath","//button[normalize-space(.)='Перезагрузить сервер' and @disabled]").await;
        browser.click("xpath","//summary[normalize-space(.)='Действия администратора Debian / Ubuntu']").await;
        for action in ["refresh","security-direct","upgrade-direct","upgrade-with-dependencies"] {
            browser.element("xpath",&format!("//code[normalize-space(.)='/usr/lib/connect-hub-re/connect-hub os-maintenance {action}']")).await;
        }
        browser.click("xpath","//summary[normalize-space(.)='Действия администратора Debian / Ubuntu']").await;
        let all_rows=browser.request("POST","/execute/sync",Some(json!({"script":"const scroll=document.querySelector('.ov-update-scroll');const cards=[...scroll.querySelectorAll('.update-category')];const fit=cards.every(e=>e.scrollHeight<=e.clientHeight+1);return cards.length===4&&fit&&scroll.scrollHeight>scroll.clientHeight;","args":[]}))).await.unwrap();assert_eq!(all_rows,true);
        browser.screenshot("update-center-dark.png").await;
        browser.click("css selector",".ov-modal button[aria-label=Закрыть]").await;
        browser.click("xpath","//button[normalize-space(.)='Настройки']").await;
        browser.click("css selector","[data-settings-card=security]").await;
        browser.click("xpath", "//button[normalize-space(.)='Проверить сертификат']").await;
        browser.element("css selector", "[data-https-status=not_configured]").await;

        browser.click("css selector","[data-settings-nav=appearance]").await;
        browser.click("xpath", "//button[normalize-space(.)='Светлая тема']").await;
        browser.element("xpath", "//button[normalize-space(.)='Светлая тема' and @aria-pressed='true']").await;
        browser.element("css selector", "main.app:not(.dark)").await;
        browser.click("css selector","[data-palette-choice=pantone-2020-19-4052]").await;
        browser.element("css selector","main.app[data-palette=pantone-2020-19-4052]").await;
        browser.request("POST", "/refresh", Some(json!({}))).await.unwrap();
        browser.click("xpath", "//button[normalize-space(.)='Настройки']").await;
        browser.click("css selector","[data-settings-card=appearance]").await;
        browser.element("xpath", "//button[normalize-space(.)='Светлая тема' and @aria-pressed='true']").await;
        browser.element("css selector", "main.app:not(.dark)[data-palette=pantone-2020-19-4052]").await;
        browser.screenshot("settings-appearance-light.png").await;
        browser.click("xpath", "//button[normalize-space(.)='Тёмная тема']").await;
        browser.element("css selector", "main.app.dark").await;
        browser.click("css selector","[data-palette-choice=concept-3]").await;
        browser.element("css selector","main.app.dark[data-palette=concept-3]").await;
        // Independent, persisted list and tile modes plus bilingual settings.
        browser.click("css selector","[data-layout-choice=list]").await;
        browser.click("xpath","//button[contains(.,'Все настройки')]").await;
        browser.element("css selector",".settings-grid.settings-list[data-settings-layout=list]").await;
        browser.request("POST","/refresh",Some(json!({}))).await.unwrap();
        browser.element("css selector",".settings-grid.settings-list[data-settings-layout=list]").await;
        browser.click("css selector","[data-settings-card=appearance]").await;
        browser.element("css selector","[data-layout-choice=list][aria-pressed=true]").await;
        browser.click("css selector","[data-layout-choice=tiles]").await;
        browser.click("css selector","[data-settings-nav=panel]").await;
        browser.click("css selector","[data-language-choice=en]").await;
        browser.element("css selector","html[lang=en]").await;
        browser.element("xpath","//h2[normalize-space(.)='Current panel configuration']").await;
        browser.element("css selector","[data-language-choice=en][aria-pressed=true]").await;
        browser.click("xpath","//button[contains(.,'All settings')]").await;
        browser.type_text("input[name=settings-search]","database").await;
        browser.click("css selector","[data-settings-card=data]").await;
        browser.element("xpath","//h2[normalize-space(.)='Data storage']").await;
        browser.element("css selector","[data-storage-status=true]").await;
        browser.click("css selector","[data-settings-nav=panel]").await;
        browser.click("css selector","[data-language-choice=ru]").await;
        browser.element("css selector","html[lang=ru]").await;
        browser.element("xpath","//h2[normalize-space(.)='Текущая конфигурация панели']").await;
        // Mobile layout: same cards and internal navigation, no horizontal overflow.
        browser.request("POST","/window/rect",Some(json!({"width":390,"height":844}))).await.unwrap();
        browser.click("xpath","//button[contains(.,'Все настройки')]").await;
        browser.element("css selector","[data-settings-card=security]").await;
        let fit=browser.request("POST","/execute/sync",Some(json!({"script":"return document.documentElement.scrollWidth <= window.innerWidth;","args":[]}))).await.unwrap();
        assert_eq!(fit,true);
        browser.screenshot("settings-mobile.png").await;
        browser.click("css selector","[data-settings-card=panel]").await;
        browser.element("css selector","[data-settings-nav=panel][aria-current=page]").await;
        browser.element("css selector","[data-panel-settings=true]").await;
        browser.request("POST","/window/rect",Some(json!({"width":1280,"height":900}))).await.unwrap();
        println!("Browser settings: 13 compact cards, search, single navigation and all sections, persistent palette/light/dark, list/tiles, Russian/English and mobile layout verified");
        browser.click("xpath", "//button[normalize-space(.)='Обзор']").await;
        browser.element("css selector","[data-widget=cpu]").await;
        let icons=browser.request("POST","/execute/sync",Some(json!({"script":"return [...document.querySelectorAll('.hub-header svg[data-original-icon]')].map(e=>e.getAttribute('data-original-icon'));","args":[]}))).await.unwrap();
        assert_eq!(icons,json!(["dashboard","link","search","setting","sun","github","logout"]));
        for (resource,icon) in [("cpu","dashboard"),("memory","database"),("swap","swap"),("disk","hdd")]{
            browser.element("css selector",&format!("[data-widget={resource}] svg[data-original-icon={icon}]")).await;
        }
        browser.element("css selector","[data-widget=swap]").await;
        browser.element("css selector","[data-host-history=memory]").await;
        browser.screenshot("overview-desktop.png").await;
        browser.request("POST","/window/rect",Some(json!({"width":2400,"height":1280}))).await.unwrap();
        sleep(Duration::from_millis(650)).await;
        browser.screenshot("overview-reference-size.png").await;
        let exact=browser.request("POST","/execute/sync",Some(json!({"script":"const r=document.querySelector('[data-slot=cpu]').getBoundingClientRect(), h=document.querySelector('.hub-header').getBoundingClientRect();return Math.abs(r.width-400)<3&&Math.abs(r.height-384)<3&&Math.abs(h.height-58)<1&&Math.abs(r.left-h.left)<1;","args":[]}))).await.unwrap();assert_eq!(exact,true);
        browser.click("css selector","button[aria-label='Переключить тему']").await;
        browser.element("css selector","main.app:not(.dark)").await;
        sleep(Duration::from_millis(450)).await;
        browser.screenshot("overview-light-reference-size.png").await;
        let light=browser.request("POST","/execute/sync",Some(json!({"script":"const app=document.querySelector('.app');const card=document.querySelector('.ov-tile');return getComputedStyle(app).backgroundImage.includes('radial-gradient')&&getComputedStyle(card).backgroundImage.includes('linear-gradient')&&getComputedStyle(card).boxShadow!=='none';","args":[]}))).await.unwrap();assert_eq!(light,true);
        browser.click("css selector","button[aria-label='Переключить тему']").await;
        browser.element("css selector","main.app.dark").await;

        browser.request("POST","/window/rect",Some(json!({"width":390,"height":844}))).await.unwrap();
        sleep(Duration::from_millis(650)).await;
        let geometry=browser.request("POST","/execute/sync",Some(json!({"script":"const tiles=[...document.querySelectorAll('.ov-dashboard-grid .ov-tile')];const [a,b,c,d]=tiles.map(e=>e.getBoundingClientRect());return [...document.querySelectorAll('.ov-dashboard-grid > .ov-widget')].map(e=>e.dataset.slot).join(',')==='cpu,memory,swap,disk,keys,security,traffic' && tiles.length===4 && a.top===b.top && c.top===d.top && a.left===c.left && b.left===d.left && b.left>a.left && c.top>a.top && document.documentElement.scrollWidth<=window.innerWidth && getComputedStyle(document.querySelector('.hub-header')).gridTemplateRows.split(' ').length===2;","args":[]}))).await.unwrap();
        assert_eq!(geometry,true);
        browser.screenshot("overview-mobile.png").await;
        browser.click("xpath","//button[contains(.,'Изменить') and ancestor::div[contains(@class,'ov-layout-toolbar')]]").await;
        browser.element("css selector",".ov-dashboard-grid[data-editing=true]").await;
        let keyboard=browser.element("css selector","[data-slot=cpu] .ov-drag").await;
        browser.request("POST",&format!("/element/{keyboard}/value"),Some(json!({"text":"\u{e014}"}))).await.unwrap();
        browser.element("css selector",".ov-dashboard-grid > .ov-widget:first-child[data-slot=memory]").await;
        browser.click("xpath","//button[contains(.,'Сбросить') and ancestor::div[contains(@class,'ov-layout-toolbar')]]").await;
        browser.element("css selector",".ov-dashboard-grid > .ov-widget:first-child[data-slot=cpu]").await;
        browser.click("xpath","//button[normalize-space(.)='Отмена']").await;
        browser.request("POST","/window/rect",Some(json!({"width":1280,"height":900}))).await.unwrap();
        let desktop=browser.request("POST","/execute/sync",Some(json!({"script":"const w=[...document.querySelectorAll('.ov-dashboard-grid > .ov-widget')]; const r=w.map(e=>e.getBoundingClientRect());return w.map(e=>e.dataset.slot).join(',')==='cpu,memory,keys,security,swap,disk,traffic' && r.slice(0,4).every(x=>Math.abs(x.top-r[0].top)<1) && Math.abs(r[4].top-r[6].top)<1 && Math.abs(r[6].right-r[3].right)<1 && r[6].width>r[0].width*1.9;","args":[]}))).await.unwrap();
        assert_eq!(desktop,true);
        browser.element("xpath","//button[normalize-space(.)='Перезапуск' and @disabled]").await;
        browser.element("css selector", "[data-host-metric=memory]").await;
        for engine in ["xray","sudoku","mtproto"] {
            browser.element("css selector",&format!("[data-overview-engine={engine}][title]:not([title=\"Нет данных\"])")).await;
        }
        browser.element("xpath", "//span[@data-host-metric='memory' and normalize-space(.)!='—']").await;
        browser.element("css selector", "[data-host-history=memory] path.history-values[d^=M]").await;
        let painted=browser.request("POST","/execute/sync",Some(json!({"script":"const svg=document.querySelector('[data-host-history=disk]');const pct=Number(document.querySelector('[data-host-metric=disk]').textContent);const marker=svg.querySelector('.resource-latest'),area=svg.querySelector('.resource-history-area');const height=svg.viewBox.baseVal.height;const y=Number(marker.getAttribute('cy'));const layers=[...svg.querySelectorAll('.resource-history-area')];return pct>0&&Math.abs(y-((height-20)-pct/100*(height-28)))<0.1&&layers.length>=20&&layers.every(p=>Number(getComputedStyle(p).fillOpacity)>0&&p.getAttribute('d').includes('Z'))&&area.getBBox().height>0;","args":[]}))).await.unwrap();assert_eq!(painted,true);
        let chart_width=browser.request("POST","/execute/sync",Some(json!({"script":"const e=document.querySelector('[data-host-history=memory]');return e.getBoundingClientRect().width>e.closest('.ov-tile').getBoundingClientRect().width*.8;","args":[]}))).await.unwrap();assert_eq!(chart_width,true);
        browser.click("xpath","//button[normalize-space(.)='Журнал']").await;
        browser.element("css selector",".ov-modal .ov-log-toolbar").await;
        browser.element("css selector",".ov-log-lines .ov-log-line").await;
        browser.element("xpath","//div[contains(@class,'ov-log-line')][contains(.,'Администратор вошёл в панель')]").await;
        browser.screenshot("overview-log.png").await;
        browser.click("css selector",".ov-modal button[aria-label=Закрыть]").await;
        browser.click("xpath","//button[normalize-space(.)='Ещё']").await;
        browser.element("css selector",".ov-more-menu [role=separator]").await;
        let menu_fit=browser.request("POST","/execute/sync",Some(json!({"script":"const r=document.querySelector('.ov-more-menu').getBoundingClientRect();return r.right<=document.documentElement.clientWidth&&r.left>=0&&document.documentElement.scrollWidth<=window.innerWidth;","args":[]}))).await.unwrap();assert_eq!(menu_fit,true);
        browser.screenshot("overview-more.png").await;
        browser.click("css selector",".overview .ov-tile-head").await;
        let closed=browser.request("POST","/execute/sync",Some(json!({"script":"return !document.querySelector('.ov-more-menu');","args":[]}))).await.unwrap();assert_eq!(closed,true);
        browser.click("xpath","//button[normalize-space(.)='Ещё']").await;
        browser.click("css selector","button[aria-label=Поиск]").await;
        browser.element("css selector",".cp-modal input").await;
        let palette=browser.request("POST","/execute/sync",Some(json!({"script":"const e=document.querySelector('.cp-modal');return e.getBoundingClientRect().left>window.innerWidth/2-80&&document.activeElement===e.querySelector('input')&&!document.querySelector('.ov-more-menu');","args":[]}))).await.unwrap();assert_eq!(palette,true);
        sleep(Duration::from_millis(250)).await;
        browser.screenshot("overview-search.png").await;
        let search_input=browser.element("css selector",".cp-modal input").await;
        browser.request("POST",&format!("/element/{search_input}/value"),Some(json!({"text":"\u{e015}"}))).await.unwrap();
        browser.element("css selector",".cp-item[aria-selected=true]#cp-item-1").await;
        browser.request("POST",&format!("/element/{search_input}/value"),Some(json!({"text":"\u{e00c}"}))).await.unwrap();
        let search_closed=browser.request("POST","/execute/sync",Some(json!({"script":"return !document.querySelector('.cp-modal');","args":[]}))).await.unwrap();assert_eq!(search_closed,true);
        browser.click("xpath","//button[normalize-space(.)='Ещё']").await;
        browser.click("xpath","//button[normalize-space(.)='Метрики Xray']").await;
        browser.element("css selector","[data-xray-usage-empty=true]").await;
        browser.element("xpath","//p[normalize-space(.)='Нет сохранённых измерений.']").await;
        browser.click("css selector",".ov-modal button[aria-label=Закрыть]").await;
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
        browser.click("xpath","//button[normalize-space(.)='Обзор']").await;
        browser.click("css selector","button[aria-label=Поиск]").await;
        browser.type_text(".cp-modal input","Browser device").await;
        browser.element("xpath","//button[contains(@class,'cp-item')]/span/strong[normalize-space(.)='Browser device']").await;
        browser.click("xpath","//button[contains(@class,'cp-item')][span/strong[normalize-space(.)='Browser device']]").await;
        browser.element("css selector","[data-search-client=true]").await;
        browser.element("xpath","//div[@data-search-client='true']//strong[normalize-space(.)='Browser device']").await;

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
        browser.click("css selector",".modal details.advanced-config summary").await;
        let credentials=browser.element("css selector",".modal textarea[data-advanced-json]").await;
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
        browser.click("css selector",".modal details.advanced-config summary").await;
        let credentials=browser.element("css selector",".modal textarea[data-advanced-json]").await;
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
        browser.click("css selector",".modal details.advanced-config summary").await;
        let credentials=browser.element("css selector",".modal textarea[data-advanced-json]").await;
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
        browser.click("css selector",".modal details.advanced-config summary").await;
        let settings=browser.element("css selector",".modal textarea[data-advanced-json]").await;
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
        browser.click("css selector",".modal details.advanced-config summary").await;
        let keys=browser.element("css selector",".modal textarea[data-advanced-json]").await;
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
        browser.click("css selector",".modal details.advanced-config summary").await;
        let settings=browser.element("css selector",".modal textarea[data-advanced-json]").await;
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
        browser.click("css selector",".modal details.advanced-config summary").await;
        let keys=browser.element("css selector",".modal textarea[data-advanced-json]").await;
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
        browser.click("css selector",".modal details.advanced-config summary").await;
        let credentials=browser.element("css selector",".modal textarea[data-advanced-json]").await;
        browser.request("POST",&format!("/element/{credentials}/clear"),Some(json!({}))).await.unwrap();
        browser.type_text(".modal textarea[data-advanced-json]",&json!({"public_key":local.public_key,"address":"10.78.0.3"}).to_string()).await;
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
        browser.click("css selector","[data-settings-card=account]").await;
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
        browser.element("xpath", "//h1[normalize-space(.)='Обзор']").await;
        println!("Browser password rotation: mismatch blocked, old session closed, old password refused, new login verified");
        browser.close().await;
        server.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires built WASM assets, Chrome and WebDriver"]
async fn real_passkey_enrollment_and_two_factor_login(){
    timeout(Duration::from_secs(150),async{
        let dir=tempfile::tempdir().unwrap();let db=data::open(&dir.path().join("mfa.sqlite")).await.unwrap();
        auth::create_admin(&db,"admin",PASSWORD.into()).await.unwrap();
        let assets=PathBuf::from(std::env::var_os("CONNECT_HUB_TEST_UI_DIR").unwrap());
        let driver=PathBuf::from(std::env::var_os("CONNECT_HUB_BROWSER_DRIVER").unwrap());
        let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin=format!("http://localhost:{}",listener.local_addr().unwrap().port());
        let app=http::router(http::AppState::new(db.clone(),origin.clone()).await.unwrap(),Some(assets));
        let server=tokio::spawn(async move{axum::serve(listener,app).await.unwrap();});
        let browser=Browser::start(driver,dir.path().join("profile")).await.unwrap();
        browser.request("POST","/webauthn/authenticator",Some(json!({"protocol":"ctap2","transport":"internal","hasResidentKey":true,"hasUserVerification":true,"isUserConsenting":true,"isUserVerified":true}))).await.unwrap();
        browser.request("POST","/url",Some(json!({"url":origin}))).await.unwrap();
        browser.type_text("form.login input[autocomplete=username]","admin").await;
        browser.type_text("form.login input[autocomplete=current-password]",PASSWORD).await;
        browser.click("css selector","form.login button.primary").await;
        browser.click("xpath","//button[normalize-space(.)='Настройки']").await;
        browser.click("css selector","[data-settings-card=account]").await;
        browser.type_text("input[name=mfa-password]",PASSWORD).await;
        browser.click("xpath","//button[normalize-space(.)='Добавить Passkey']").await;
        browser.element("css selector","[data-recovery-codes=true]").await;
        let recovery=browser.request("POST","/execute/sync",Some(json!({"script":"return document.querySelector('[data-recovery-codes]').textContent.split('\\n')[0]","args":[]}))).await.unwrap();
        assert_eq!(recovery.as_str().unwrap().len(),32);
        browser.click("xpath","//button[normalize-space(.)='Сохранено']").await;
        browser.click("xpath","//button[normalize-space(.)='Выйти']").await;
        browser.type_text("form.login input[autocomplete=username]","admin").await;
        browser.type_text("form.login input[autocomplete=current-password]",PASSWORD).await;
        browser.click("css selector","form.login button.primary").await;
        browser.element("xpath","//form[contains(@class,'login')]//p[@role='alert' and normalize-space(.)!='']").await;
        browser.type_text("form.login input[autocomplete=current-password]",PASSWORD).await;
        browser.click("xpath","//button[normalize-space(.)='Войти с Passkey']").await;
        browser.element("xpath","//h1[normalize-space(.)='Обзор']").await;
        browser.click("xpath","//button[normalize-space(.)='Выйти']").await;
        browser.type_text("form.login input[autocomplete=username]","admin").await;
        browser.type_text("form.login input[autocomplete=current-password]",PASSWORD).await;
        browser.click("xpath","//button[normalize-space(.)='Двухфакторная авторизация']").await;
        browser.type_text("form.login input[autocomplete=one-time-code]",recovery.as_str().unwrap()).await;
        browser.click("css selector","form.login button.primary").await;
        browser.element("xpath","//h1[normalize-space(.)='Обзор']").await;
        browser.click("xpath","//button[normalize-space(.)='Настройки']").await;
        browser.click("css selector","[data-settings-card=account]").await;
        browser.type_text("input[name=mfa-password]",PASSWORD).await;
        browser.click("xpath","//button[normalize-space(.)='Настроить TOTP']").await;
        browser.element("css selector","[data-totp-secret=true]").await;
        let secret=browser.request("POST","/execute/sync",Some(json!({"script":"return document.querySelector('[data-totp-secret]').textContent","args":[]}))).await.unwrap();
        let mut bytes=Vec::new();let mut bits=0u32;let mut len=0u32;
        for c in secret.as_str().unwrap().bytes(){let v=b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".iter().position(|b|*b==c).unwrap() as u32;bits=(bits<<5)|v;len+=5;if len>=8{len-=8;bytes.push((bits>>len)as u8);}}
        assert_eq!(bytes.len(),20);
        let otp=|step:u64|{let key=ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,&bytes);let mac=ring::hmac::sign(&key,&step.to_be_bytes());let m=mac.as_ref();let i=(m[19]&15)as usize;format!("{:06}",(u32::from_be_bytes(m[i..i+4].try_into().unwrap())&0x7fff_ffff)%1_000_000)};
        let step=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()/30;
        browser.type_text("section[aria-label='Двухфакторная авторизация'] input[autocomplete=one-time-code]",&otp(step)).await;
        browser.click("xpath","//button[normalize-space(.)='Подтвердить TOTP']").await;
        browser.element("xpath","//button[normalize-space(.)='Отключить TOTP']").await;

        browser.click("xpath","//button[normalize-space(.)='Выйти']").await;
        browser.type_text("form.login input[autocomplete=username]","admin").await;
        browser.type_text("form.login input[autocomplete=current-password]",PASSWORD).await;
        browser.click("xpath","//button[normalize-space(.)='Двухфакторная авторизация']").await;
        browser.type_text("form.login input[autocomplete=one-time-code]",recovery.as_str().unwrap()).await;
        browser.click("css selector","form.login button.primary").await;
        browser.element("xpath","//form[contains(@class,'login')]//p[@role='alert' and normalize-space(.)!='']").await;

        browser.type_text("form.login input[autocomplete=current-password]",PASSWORD).await;
        let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()/30;
        browser.type_text("form.login input[autocomplete=one-time-code]",&otp((step+1).max(now))).await;
        browser.click("css selector","form.login button.primary").await;
        browser.element("xpath","//h1[normalize-space(.)='Обзор']").await;
        browser.close().await;server.abort();
    }).await.unwrap();
}
