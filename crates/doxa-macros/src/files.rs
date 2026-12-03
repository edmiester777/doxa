//! `#[derive(Files)]`: `HasFiles` for the model's `ActiveModel`, from its `#[file(bucket = …)]`
//! columns.

use proc_macro2::TokenStream;
use quote::quote;
use syn::{Data, DeriveInput, Fields, Path};

pub fn expand(input: TokenStream) -> syn::Result<TokenStream> {
    let input: DeriveInput = syn::parse2(input)?;
    let Data::Struct(data) = &input.data else {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "`Files` goes on a model struct",
        ));
    };
    let Fields::Named(fields) = &data.fields else {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "`Files` needs named fields",
        ));
    };

    let mut columns = Vec::new();
    for field in &fields.named {
        for attr in field.attrs.iter().filter(|a| a.path().is_ident("file")) {
            let mut bucket: Option<Path> = None;
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("bucket") {
                    bucket = Some(meta.value()?.parse()?);
                    Ok(())
                } else {
                    Err(meta.error("expected `bucket = …`"))
                }
            })?;
            let bucket =
                bucket.ok_or_else(|| syn::Error::new_spanned(attr, "expected `bucket = …`"))?;
            columns.push((field.ident.clone().expect("named"), bucket));
        }
    }
    if columns.is_empty() {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "mark each file column `#[file(bucket = …)]`",
        ));
    }

    let pending = columns
        .iter()
        .map(|(name, bucket)| quote!(::doxa::files::__pending::<#bucket, _>(&self.#name)));
    Ok(quote! {
        impl ::doxa::files::HasFiles for ActiveModel {
            fn pending_files(
                &self,
            ) -> ::std::vec::Vec<::std::sync::Arc<::doxa::files::PendingFile>> {
                [#(#pending),*].into_iter().flatten().collect()
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_marked_column_is_read_in_its_bucket() {
        let out = expand(quote! {
            pub struct Model {
                pub id: Uuid,
                #[file(bucket = Avatars)]
                pub avatar: Option<StoredFile<Avatars>>,
                #[file(bucket = crate::Docs)]
                pub resume: StoredFile<crate::Docs>,
            }
        })
        .unwrap()
        .to_string();
        assert!(
            out.contains("__pending :: < Avatars , _ > (& self . avatar)"),
            "{out}"
        );
        assert!(
            out.contains("__pending :: < crate :: Docs , _ > (& self . resume)"),
            "{out}"
        );
        assert!(!out.contains("self . id"), "{out}");
    }

    #[test]
    fn a_model_with_no_file_column_is_refused() {
        let err = expand(quote!(
            pub struct Model {
                pub id: Uuid,
            }
        ))
        .unwrap_err();
        assert!(err.to_string().contains("#[file(bucket"), "{err}");
    }

    #[test]
    fn a_file_attribute_without_a_bucket_is_refused() {
        let err = expand(quote! {
            pub struct Model { #[file(kind = Avatars)] pub a: StoredFile<Avatars> }
        })
        .unwrap_err();
        assert!(err.to_string().contains("bucket"), "{err}");
    }
}
