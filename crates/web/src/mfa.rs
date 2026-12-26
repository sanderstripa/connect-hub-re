use crate::api;
use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD as B64};
use connect_hub_domain::Identity;
use leptos::prelude::*;
use serde_json::{Value,json};
use wasm_bindgen::{JsCast,JsValue};
use wasm_bindgen_futures::{JsFuture,spawn_local};
use web_sys::{AuthenticatorAssertionResponse,AuthenticatorAttestationResponse,CredentialCreationOptions,CredentialRequestOptions,PublicKeyCredential,js_sys::{Array,JSON,Reflect,Uint8Array}};
fn browser_error(_:JsValue)->String{"Не удалось подтвердить Passkey. Проверьте HTTPS, поддержку браузера и повторите.".into()}
fn get(o:&JsValue,k:&str)->Result<JsValue,String>{Reflect::get(o,&k.into()).map_err(browser_error)}
fn set(o:&JsValue,k:&str,v:&JsValue)->Result<(),String>{Reflect::set(o,&k.into(),v).map_err(browser_error)?.then_some(()).ok_or_else(||"Не удалось подготовить Passkey.".into())}
fn binary(o:&JsValue,k:&str)->Result<(),String>{
    let s=get(o,k)?.as_string().ok_or("Недопустимый параметр Passkey")?;
    let b=B64.decode(s).map_err(|_|"Недопустимый параметр Passkey")?;
    set(o,k,&Uint8Array::from(b.as_slice()).into())
}
fn options(v:&Value,creation:bool)->Result<JsValue,String>{
    let o=JSON::parse(&v.to_string()).map_err(browser_error)?;binary(&o,"challenge")?;
    if creation{binary(&get(&o,"user")?,"id")?}
    let list=get(&o,if creation{"excludeCredentials"}else{"allowCredentials"})?;
    if !list.is_undefined(){for item in Array::from(&list).iter(){binary(&item,"id")?}}
    let wrapper=web_sys::js_sys::Object::new();set(wrapper.as_ref(),"publicKey",&o)?;Ok(wrapper.into())
}
fn encode(v:web_sys::js_sys::ArrayBuffer)->String{B64.encode(Uint8Array::new(&v).to_vec())}
async fn credentials(v:&Value,creation:bool)->Result<PublicKeyCredential,String>{
    let browser=web_sys::window().ok_or("Браузер недоступен")?;
    let container=browser.navigator().credentials();let options=options(v,creation)?;
    let promise=if creation{container.create_with_options(&options.unchecked_into::<CredentialCreationOptions>())}else{container.get_with_options(&options.unchecked_into::<CredentialRequestOptions>())}.map_err(browser_error)?;
    let result=JsFuture::from(promise).await.map_err(browser_error)?;
    result.dyn_into().map_err(browser_error)
}
async fn assertion(v:&Value)->Result<Value,String>{
    let key=credentials(v,false).await?;let id=encode(key.raw_id());
    let r:AuthenticatorAssertionResponse=key.response().dyn_into().map_err(|_|"Некорректный ответ Passkey")?;
    Ok(json!({"id":id,"client_data":encode(r.client_data_json()),"authenticator_data":encode(r.authenticator_data()),"signature":encode(r.signature())}))
}
async fn registration(v:&Value)->Result<Value,String>{
    let key=credentials(v,true).await?;let id=encode(key.raw_id());
    let r:AuthenticatorAttestationResponse=key.response().dyn_into().map_err(|_|"Некорректный ответ Passkey")?;
    if r.get_public_key_algorithm().map_err(browser_error)? != -7{return Err("Требуется Passkey ES256.".into())}
    let public_key=r.get_public_key().map_err(browser_error)?.ok_or("Браузер не предоставляет публичный ключ")?;
    Ok(json!({"id":id,"client_data":encode(r.client_data_json()),"authenticator_data":encode(r.get_authenticator_data().map_err(browser_error)?),"public_key":encode(public_key)}))
}
pub async fn passkey_login(username:String,password:String)->Result<Identity,String>{
    let start:Value=api::post("/auth/passkey/start",&json!({"username":username,"password":password})).await?;
    let a=assertion(&start["options"]).await?;
    api::post("/auth/passkey/finish",&json!({"ticket":start["ticket"],"assertion":a})).await
}
async fn enroll(password:String,label:String)->Result<Value,String>{
    let start:Value=api::post("/auth/mfa/passkey/start",&json!({"password":password,"label":label})).await?;
    let r=registration(&start["options"]).await?;
    let options=json!({"challenge":start["proof"],"rpId":start["rp_id"],"userVerification":"required","timeout":120000,"allowCredentials":[{"type":"public-key","id":r["id"]}]});
    let a=assertion(&options).await?;
    api::post("/auth/mfa/passkey/finish",&json!({"ticket":start["ticket"],"registration":r,"assertion":a})).await
}
#[component]
pub fn MfaCard()->impl IntoView{
    let status=RwSignal::new(None::<Value>);let password=RwSignal::new(String::new());let label=RwSignal::new("Мой Passkey".to_string());
    let setup=RwSignal::new(None::<Value>);let code=RwSignal::new(String::new());
    let codes=RwSignal::new(Vec::<String>::new());let error=RwSignal::new(String::new());let busy=RwSignal::new(false);
    spawn_local(async move{match api::get("/auth/mfa").await{Ok(v)=>{let _=status.try_set(Some(v));},Err(e)=>{let _=error.try_set(e);}}});
    let done=move|result:Result<Value,String>|{
        match result{Ok(v)=>{let _=status.try_set(Some(v["status"].clone()));let _=codes.try_set(v["recovery_codes"].as_array().into_iter().flatten().filter_map(|v|v.as_str().map(str::to_owned)).collect());},Err(e)=>{let _=error.try_set(e);}}
        let _=busy.try_set(false);
    };
    let change=Callback::new(move|(action,id):(String,Option<String>)|{
        if busy.get_untracked(){return}let p=password.get_untracked();if p.is_empty(){error.set("Введите текущий пароль.".into());return}
        if action.starts_with("remove")&&!web_sys::window().and_then(|w|w.confirm_with_message("Удалить этот способ входа? Последний фактор отключает двухфакторную авторизацию.").ok()).unwrap_or(false){return}
        if action=="recovery"&&!web_sys::window().and_then(|w|w.confirm_with_message("Старые резервные коды станут недействительными. Продолжить?").ok()).unwrap_or(false){return}
        password.set(String::new());busy.set(true);error.set(String::new());codes.set(Vec::new());
        spawn_local(async move{done(api::post("/auth/mfa",&json!({"password":p,"action":action,"id":id})).await)});
    });
    view!{<section class="password-form" aria-label="Двухфакторная авторизация">
        <h3>"Двухфакторная авторизация"</h3>
        <p role="status">{move||match status.get(){None=>"Получение состояния…",Some(v) if v["enabled"]==true=>"Включена",_=>"Отключена"}}</p>
        <label>"Текущий пароль для изменения защиты"<input name="mfa-password" type="password" autocomplete="current-password" prop:value=move||password.get() on:input=move|e|password.set(event_target_value(&e)) disabled=move||busy.get()/></label>
        {move||status.get().map(|v|{
            let totp=v["totp"]==true;let enabled=v["enabled"]==true;
            let keys=v["passkeys"].as_array().cloned().unwrap_or_default();
            view!{
                <div class="actions">
                {if totp{view!{<button type="button" disabled=move||busy.get() on:click=move|_|change.run(("remove_totp".into(),None))>"Отключить TOTP"</button>}.into_any()}else{
                    view!{<button type="button" disabled=move||busy.get()||setup.get().is_some() on:click=move|_|{
                        let p=password.get_untracked();if p.is_empty(){error.set("Введите текущий пароль.".into());return}
                        password.set(String::new());busy.set(true);error.set(String::new());codes.set(Vec::new());
                        spawn_local(async move{match api::post("/auth/mfa/totp/start",&json!({"password":p})).await{Ok(v)=>{let _=setup.try_set(Some(v));},Err(e)=>{let _=error.try_set(e);}}let _=busy.try_set(false);});
                    }>"Настроить TOTP"</button>}.into_any()}}
                </div>
                <label>"Название Passkey"<input maxlength="64" prop:value=move||label.get() on:input=move|e|label.set(event_target_value(&e))/></label>
                <button type="button" disabled=move||busy.get() on:click=move|_|{
                    let p=password.get_untracked();let l=label.get_untracked();if p.is_empty()||l.trim().is_empty(){error.set("Введите текущий пароль и название.".into());return}
                    password.set(String::new());busy.set(true);error.set(String::new());codes.set(Vec::new());
                    spawn_local(async move{done(enroll(p,l).await)});
                }>"Добавить Passkey"</button>
                {keys.into_iter().map(|k|{let id=k["id"].as_str().unwrap_or_default().to_owned();let name=k["label"].as_str().unwrap_or_default().to_owned();let usable=k["usable"]==true;
                    view!{<div class="actions"><span>{name}{if usable{""}else{" (другой домен)"}}</span><button type="button" disabled=move||busy.get() on:click=move|_|change.run(("remove_passkey".into(),Some(id.clone())))>"Удалить"</button></div>}
                }).collect_view()}
                {enabled.then(||view!{<p>"Резервных кодов осталось: "{v["recovery_count"].as_u64().unwrap_or(0)}</p><button type="button" disabled=move||busy.get() on:click=move|_|change.run(("recovery".into(),None))>"Создать новые резервные коды"</button>})}
            }
        })}
        {move||setup.get().map(|v|{
            let ticket=v["ticket"].as_str().unwrap_or_default().to_owned();
            view!{<div class="card"><p>"Отсканируйте QR-код в приложении аутентификации или введите секрет вручную."</p><img width="180" height="180" alt="QR TOTP" src=v["qr"].as_str().unwrap_or_default().to_owned()/><code data-totp-secret="true">{v["secret"].as_str().unwrap_or_default().to_owned()}</code>
            <label>"Шестизначный код"<input inputmode="numeric" maxlength="6" autocomplete="one-time-code" prop:value=move||code.get() on:input=move|e|code.set(event_target_value(&e))/></label>
            <button type="button" disabled=move||busy.get() on:click=move|_|{let c=code.get_untracked();if c.len()!=6{return}let t=ticket.clone();code.set(String::new());setup.set(None);busy.set(true);error.set(String::new());spawn_local(async move{done(api::post("/auth/mfa/totp/finish",&json!({"ticket":t,"code":c})).await)});}>"Подтвердить TOTP"</button>
            <button type="button" on:click=move|_|{setup.set(None);code.set(String::new())}>"Отмена"</button></div>}
        })}
        <Show when=move||!codes.get().is_empty()><div class="card" role="status"><strong>"Сохраните резервные коды сейчас. Каждый действует один раз."</strong><pre data-recovery-codes="true">{move||codes.get().join("\n")}</pre><button type="button" on:click=move|_|codes.set(Vec::new())>"Сохранено"</button></div></Show>
        <p class="error" role="alert">{move||error.get()}</p>
    </section>}
}
