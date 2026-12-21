use leptos::prelude::*;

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
pub(crate) fn Settings(username: String, theme: RwSignal<Theme>) -> impl IntoView {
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
        </section>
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
