//! Endpoint definitions, grouped by API area.
//!
//! Each struct is a complete description of one HTTP call. Construct it,
//! hand it to a transport via [`crate::build_request`], and decode the
//! response with [`crate::Endpoint::decode`].

pub mod auth;
pub mod config;
pub mod directory;
pub mod dropzone;
pub mod file;
pub mod group;
pub mod keys;
pub mod message;
pub mod package;
pub mod recipient;

/// Implement [`crate::Endpoint`] with less boilerplate.
///
/// ```ignore
/// endpoint!(Name -> Output, Method::Get, |s| format!("/path/{}/", seg(&s.id)),
///     body: |s| RequestBody::json(&json!({...})),
///     decode: |s, env| Ok(...));
/// ```
macro_rules! endpoint {
    (
        $name:ty => $out:ty,
        $method:expr,
        |$s:ident| $path:expr
        $(, base: $base:expr)?
        $(, query: |$sq:ident| $query:expr)?
        $(, body: |$sb:ident| $body:expr)?
        , decode: |$sd:ident, $env:ident| $decode:expr $(,)?
    ) => {
        impl $crate::Endpoint for $name {
            type Output = $out;

            fn method(&self) -> $crate::Method {
                $method
            }

            fn path(&self) -> String {
                let $s = self;
                $path
            }

            $(
                fn base(&self) -> $crate::ApiBase {
                    $base
                }
            )?

            $(
                fn query(&self) -> Vec<(&'static str, String)> {
                    let $sq = self;
                    $query
                }
            )?

            $(
                fn body(&self) -> $crate::RequestBody {
                    let $sb = self;
                    $body
                }
            )?

            #[allow(unused_variables)]
            fn decode_envelope(
                &self,
                $env: $crate::Envelope,
            ) -> Result<Self::Output, $crate::ProtocolError> {
                let $sd = self;
                $decode
            }
        }
    };
}

pub(crate) use endpoint;
