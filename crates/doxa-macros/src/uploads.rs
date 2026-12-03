//! A route's `Upload<B>` arguments, gathered into one extractor that reads the body once and
//! hands each argument the parts named after it.

use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::{FnArg, ItemFn, Pat, Result, Type};

use crate::ty::{first_type_arg, last_ident};

/// Replace `item_fn`'s `Upload` arguments with one trailing `Uploads<…>`; the marker it names.
pub fn rewrite(item_fn: &mut ItemFn) -> Result<TokenStream> {
    let mut found: Vec<(Pat, Type, Type, String)> = Vec::new();
    let mut kept = syn::punctuated::Punctuated::<FnArg, syn::Token![,]>::new();
    for arg in std::mem::take(&mut item_fn.sig.inputs) {
        let upload = match &arg {
            FnArg::Typed(pt) if last_ident(&pt.ty).as_deref() == Some("Upload") => {
                first_type_arg(&pt.ty).cloned().map(|b| (pt.clone(), b))
            }
            _ => None,
        };
        let Some((pt, bucket)) = upload else {
            kept.push(arg);
            continue;
        };
        let name = match &*pt.pat {
            Pat::Ident(p) => p.ident.to_string().trim_start_matches('_').to_owned(),
            _ => String::new(),
        };
        if name.is_empty() {
            return Err(syn::Error::new_spanned(
                &pt.pat,
                "an upload's field is named after its argument: give it a name",
            ));
        }
        found.push((*pt.pat, *pt.ty, bucket, name));
    }
    item_fn.sig.inputs = kept;
    if found.is_empty() {
        return Ok(TokenStream::new());
    }

    let marker = format_ident!("__DoxaUploads_{}", item_fn.sig.ident);
    let vis = &item_fn.vis;
    let pats = found.iter().map(|(p, ..)| p);
    let tys = found.iter().map(|(_, t, ..)| t);
    let buckets = found.iter().map(|(_, _, b, _)| b);
    let names = found.iter().map(|(.., n)| n);
    item_fn
        .sig
        .inputs
        .push(syn::parse_quote!(__doxa_uploads: ::doxa::files::Uploads<#marker>));
    item_fn.block.stmts.insert(
        0,
        syn::parse_quote!(let (#(#pats,)*) = __doxa_uploads.into_parts();),
    );
    Ok(quote! {
        #[doc(hidden)]
        #[allow(non_camel_case_types)]
        #vis struct #marker;
        impl ::doxa::files::UploadFields for #marker {
            const NAMES: &'static [&'static str] = &[#(#names),*];
            const DIRECTORIES: &'static [bool] =
                &[#(<#buckets as ::doxa::files::Bucket>::DIRECTORIES),*];
            type Uploads = (#(#tys,)*);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uploads_become_one_trailing_extractor_named_by_their_arguments() {
        let mut f: ItemFn = syn::parse_quote! {
            pub async fn f(a: Upload<A>, State(db): State<Db>, mut _photos: Upload<P>) {}
        };
        let marker = rewrite(&mut f).unwrap().to_string();
        let sig = quote!(#f).to_string();
        assert!(
            sig.contains("State (db) : State < Db > , __doxa_uploads"),
            "{sig}"
        );
        assert!(sig.contains("let (a , mut _photos ,)"), "{sig}");
        assert!(marker.contains("\"a\" , \"photos\""), "{marker}");
        assert!(marker.contains("pub struct __DoxaUploads_f"), "{marker}");
    }

    #[test]
    fn an_upload_needs_a_name() {
        let mut f: ItemFn = syn::parse_quote! { async fn f(_: Upload<A>) {} };
        assert!(rewrite(&mut f).is_err());
    }
}
