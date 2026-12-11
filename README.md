# n8n-nodes-http-message-signatures

An n8n community node that signs an HTTP request with Ed25519 following [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) (HTTP Message Signatures), and returns the `Signature-Input`, `Signature` and `Content-Digest` ([RFC 9530](https://www.rfc-editor.org/rfc/rfc9530), sha-256) headers, ready to attach to an HTTP Request node.

## Why

Agents and bots increasingly have to prove who they are to the services they call. Web Bot Auth and AAuth both rest on the same primitive: the request carries a signature over selected parts of itself, made with a key the caller controls. n8n workflows are where many of those agents run, and until now signing had to be hand-written in a Code node. This node does it once, correctly, with the private key kept in an n8n credential.

## Credential

**HTTP Message Signature (Ed25519) API**: private key (PKCS#8 PEM or JWK) and key ID. The key never appears in a node parameter or in the node output.

## Node

Inputs: method, URL, headers you want to cover, body, covered components, and options (label, `created`, `expires`, `nonce`, `tag`).

- Default covered components: `@method`, `@authority`, `@path`, plus `content-digest` when there is a body.
- Also supported: `@query`, `@scheme`, `@target-uri`, `@request-target`, and any header present in the Headers list.
- Output (merged into the item): `headers` (`Signature-Input`, `Signature`, and `Content-Digest` if there is a body), plus `signatureInput`, `signature`, `contentDigest`.

## Example workflow

1. **Set**: put `url`, `method` and `body` in the item.
2. **HTTP Message Signature**: map them to the node fields; pick the credential.
3. **HTTP Request**: same URL, method and exact body; add headers from `{{ $json.headers }}` (send as JSON, "Specify Headers: Using JSON").

The body you sign must be the exact bytes the HTTP Request node sends, or the digest will not match.

## Tests

`npm test` runs the RFC 9421 Appendix B.2.6 Ed25519 vector (byte-for-byte signature match) and a sign/verify round trip.

## Limits (v0.1)

- Ed25519 only. No RSA, ECDSA or HMAC.
- Signs requests only; there is no verification node.
- No `@query-param`, structured-field (`sf`), `bs`, `key`, `req` or `tr` component parameters, and no multiple signatures on one message.
- `@authority` comes from the URL, so it must match the `Host` the HTTP Request node will send.

MIT license.
