//! `UploadSource`: what a route's `Upload` argument takes on each platform.

use crate::multipart::Multipart;

/// The files for a route's `Upload` argument: a `web_sys::File` or `FileList` in the browser, a
/// file or directory path elsewhere.
#[diagnostic::on_unimplemented(
    message = "`{Self}` can't be uploaded",
    note = "pass a `web_sys::File` or `web_sys::FileList` in the browser, or a path elsewhere"
)]
pub trait UploadSource {
    #[doc(hidden)]
    fn add_to(self, name: &str, form: Multipart) -> Result<Multipart, String>;
}

#[cfg(not(target_arch = "wasm32"))]
impl<P: AsRef<std::path::Path>> UploadSource for P {
    fn add_to(self, name: &str, form: Multipart) -> Result<Multipart, String> {
        let path = self.as_ref();
        form.path(name, path)
            .map_err(|e| format!("couldn't read `{}`: {e}", path.display()))
    }
}

#[cfg(target_arch = "wasm32")]
impl UploadSource for &web_sys::File {
    fn add_to(self, name: &str, form: Multipart) -> Result<Multipart, String> {
        // A file picked from a directory knows its path inside it.
        let path = js_sys::Reflect::get(self, &"webkitRelativePath".into())
            .ok()
            .and_then(|p| p.as_string())
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| self.name());
        Ok(form.blob(name, path, self))
    }
}

#[cfg(target_arch = "wasm32")]
impl UploadSource for web_sys::File {
    fn add_to(self, name: &str, form: Multipart) -> Result<Multipart, String> {
        (&self).add_to(name, form)
    }
}

#[cfg(target_arch = "wasm32")]
impl UploadSource for &web_sys::FileList {
    fn add_to(self, name: &str, form: Multipart) -> Result<Multipart, String> {
        (0..self.length())
            .filter_map(|i| self.item(i))
            .try_fold(form, |form, file| file.add_to(name, form))
    }
}

#[cfg(target_arch = "wasm32")]
impl UploadSource for web_sys::FileList {
    fn add_to(self, name: &str, form: Multipart) -> Result<Multipart, String> {
        (&self).add_to(name, form)
    }
}
