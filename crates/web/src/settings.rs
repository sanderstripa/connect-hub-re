use crate::api;
use connect_hub_domain::{Identity, PasswordRotationRequest};
use leptos::{html, prelude::*};
use wasm_bindgen_futures::spawn_local;

const KEY: &str = "connect-hub-theme";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Theme {
    Light,
    Dark,
}

impl Theme {
    fn value(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    fn from_preference(value: Option<&str>) -> Self {
        match value {
            Some("light") => Self::Light,
            _ => Self::Dark,
        }
    }

    pub(crate) fn load() -> Self {
        let saved = web_sys::window()
            .and_then(|window| window.local_storage().ok().flatten())
            .and_then(|storage| storage.get_item(KEY).ok().flatten());
        Self::from_preference(saved.as_deref())
    }

    pub(crate) fn is_dark(self) -> bool {
        self == Self::Dark
    }

    fn store(self) -> bool {
        web_sys::window()
            .and_then(|window| window.local_storage().ok().flatten())
            .is_some_and(|storage| storage.set_item(KEY, self.value()).is_ok())
    }
}

#[component]
pub(crate) fn Settings(
    username: String,
    theme: RwSignal<Theme>,
    session: RwSignal<Option<Identity>>,
    rotation_notice: RwSignal<bool>,
) -> impl IntoView {
    let save_failed = RwSignal::new(false);
    let select_theme = move |value| {
        theme.set(value);
        save_failed.set(!value.store());
    };

    view! {
        <h1>"Настройки"</h1>
        <section class="card status" aria-labelledby="appearance-heading">
            <h2 id="appearance-heading">"Оформление"</h2>
            <p class="muted">"Тема сохраняется в этом браузере."</p>
            <div class="actions" role="group" aria-labelledby="appearance-heading">
                <button type="button" aria-pressed=move || (theme.get() == Theme::Light).to_string()
                    class:primary=move || theme.get() == Theme::Light
                    on:click=move |_| select_theme(Theme::Light)>"Светлая тема"</button>
                <button type="button" aria-pressed=move || (theme.get() == Theme::Dark).to_string()
                    class:primary=move || theme.get() == Theme::Dark
                    on:click=move |_| select_theme(Theme::Dark)>"Тёмная тема"</button>
            </div>
            <p class="error" role="status">{move || if save_failed.get() {
                "Тема применена, но браузер не сохранил выбор."
            } else { "" }}</p>
        </section>
        <section class="card status" aria-labelledby="account-heading">
            <h2 id="account-heading">"Учётная запись"</h2>
            <p>"Текущий логин: " <strong>{username}</strong></p>
            <PasswordForm session rotation_notice/>
        </section>
        <crate::maintenance::ComponentVersions/>
        <crate::maintenance::OsUpgradePlan/>
        <crate::maintenance::HttpsCertificateCard/>
    }
}

#[component]
fn PasswordForm(
    session: RwSignal<Option<Identity>>,
    rotation_notice: RwSignal<bool>,
) -> impl IntoView {
    let current = NodeRef::<html::Input>::new();
    let replacement = NodeRef::<html::Input>::new();
    let confirmation = NodeRef::<html::Input>::new();
    let busy = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    view! {
        <form class="password-form" aria-label="Смена пароля" on:submit=move |event| {
            event.prevent_default();
            if busy.get_untracked() { return; }
            let (Some(current), Some(replacement), Some(confirmation)) =
                (current.get(), replacement.get(), confirmation.get()) else { return; };
            let current_password = current.value();
            let new_password = replacement.value();
            if new_password != confirmation.value() {
                error.set("Новые пароли не совпадают.".into());
                return;
            }
            if !(12..=1024).contains(&new_password.len()) {
                error.set("Новый пароль должен занимать от 12 до 1024 байт.".into());
                return;
            }
            if new_password == current_password {
                error.set("Новый пароль должен отличаться от текущего.".into());
                return;
            }
            current.set_value("");
            replacement.set_value("");
            confirmation.set_value("");
            busy.set(true);
            error.set(String::new());
            spawn_local(async move {
                let input = PasswordRotationRequest { current_password, new_password };
                match api::rotate_password(&input).await {
                    Ok(()) => {
                        rotation_notice.set(true);
                        session.set(None);
                    }
                    Err(message) => {
                        let _ = error.try_set(message);
                        let _ = busy.try_set(false);
                    }
                }
            });
        }>
            <p class="muted">"После смены пароля все активные сеансы завершатся."</p>
            <label>"Текущий пароль"
                <input node_ref=current name="rotation-current" type="password" autocomplete="current-password" required disabled=move || busy.get()/>
            </label>
            <label>"Новый пароль"
                <input node_ref=replacement name="rotation-new" type="password" autocomplete="new-password" required disabled=move || busy.get()/>
            </label>
            <label>"Повторите новый пароль"
                <input node_ref=confirmation name="rotation-confirmation" type="password" autocomplete="new-password" required disabled=move || busy.get()/>
            </label>
            <p class="error" role="alert">{move || error.get()}</p>
            <button type="submit" class="primary" disabled=move || busy.get()>"Сменить пароль"</button>
        </form>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_legacy_theme_values_and_dark_default() {
        for theme in [Theme::Light, Theme::Dark] {
            assert!(Theme::from_preference(Some(theme.value())) == theme);
        }
        assert!(Theme::from_preference(None).is_dark());
        assert!(Theme::from_preference(Some("invalid")).is_dark());
    }
}
