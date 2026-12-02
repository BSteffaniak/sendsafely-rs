# OAuth client metadata

`ssafe.json` is the [OAuth Client ID Metadata Document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/)
for `ssafe` and the SDK's default client. SendSafely's authorization server
(`https://oauth.sendsafely.com`, `client_id_metadata_document_supported: true`)
fetches it when it sees `client_id=https://bsteffaniak.github.io/sendsafely-rs/oauth/ssafe.json`,
so native apps need no pre-registration.

Publish with GitHub Pages from the `docs/` folder of the default branch. The
`client_id` field must equal the URL the file is served from.

Redirect URIs are loopback addresses without ports: per RFC 8252 §7.3 the
authorization server must allow any port on loopback redirects. If
SendSafely's server matches ports exactly, add the fixed fallback ports used
by `ssafe` (see `LoopbackListener::bind_port`).
