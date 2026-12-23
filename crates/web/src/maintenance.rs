use crate::api;
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

#[component]
pub(crate) fn HttpsCertificateCard() -> impl IntoView {
    use connect_hub_domain::HttpsCertificateStatus;
    let status=RwSignal::new(None::<HttpsCertificateStatus>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    let check=move |_| {
        if busy.get_untracked(){return;}
        busy.set(true);error.set(String::new());status.set(None);
        spawn_local(async move{
            match api::get::<HttpsCertificateStatus>("/maintenance/https-certificate").await{
                Ok(data)=>{let _=status.try_set(Some(data));}
                Err(message)=>{let _=error.try_set(message);}
            }
            let _=busy.try_set(false);
        });
    };
    view!{
        <section class="card status" aria-labelledby="https-certificate-heading">
            <div class="section-heading">
                <h2 id="https-certificate-heading">"Сертификат HTTPS"</h2>
                <button type="button" disabled=move || busy.get() on:click=check>
                    {move || if busy.get(){"Проверяю…"}else{"Проверить сертификат"}}
                </button>
            </div>
            <p class="muted">"Сертификат, который отдаёт локальный HTTPS-вход панели. Проверяется доверие по системным центрам сертификации и имени панели. Доступ извне и продление этим не проверяются."</p>
            <p class="error" role="alert">{move || error.get()}</p>
            {move || status.get().map(|data|{
                let label=match data.state.as_str(){
                    "trusted"=>"Цепочка и имя проверены",
                    "untrusted"=>"Системная проверка не прошла",
                    "not_configured"=>"HTTPS панели не настроен",
                    _=>"Не удалось подтвердить сертификат",
                };
                let address=data.host.zip(data.port).map(|(h,p)|format!("{h}:{p}"));
                view!{
                    <div data-https-status=data.state>
                        <p><strong>{label}</strong></p>
                        {address.map(|a|view!{<p>{a}</p>})}
                        {data.verify_code.filter(|n|*n!=0).map(|n|view!{<p class="muted">"Код проверки OpenSSL: " {n}</p>})}
                        {data.certificate.map(|c|view!{
                            <dl>
                                <dt>"Владелец"</dt><dd>{c.subject}</dd>
                                <dt>"Выдан"</dt><dd>{c.issuer}</dd>
                                <dt>"Действителен с (UTC)"</dt><dd>{c.not_before}</dd>
                                <dt>"Действителен до (UTC)"</dt><dd>{c.not_after}</dd>
                                <dt>"Отпечаток SHA-256"</dt><dd style="overflow-wrap:anywhere">{c.sha256_fingerprint}</dd>
                            </dl>
                        })}
                    </div>
                }
            })}
        </section>
    }
}
