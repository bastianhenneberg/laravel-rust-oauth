// The README's translations go through laravel-rust-localization, which this crate doesn't depend on: these stand in
// for the two methods the example calls, with its signatures.
pub trait LocalizationExt {
    fn with_localization_config(self, configure: impl FnOnce(&mut LocalizationConfig) + 'static) -> Self;
}

impl LocalizationExt for laravel::foundation::ApplicationBuilder {
    fn with_localization_config(self, _configure: impl FnOnce(&mut LocalizationConfig) + 'static) -> Self {
        self
    }
}

pub struct LocalizationConfig;

impl LocalizationConfig {
    pub fn add_validation_template(&mut self, _name: impl Into<String>, _template: impl Into<String>) {}
}
