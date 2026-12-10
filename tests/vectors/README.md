# Spec test vectors

JSON examples extracted from the official documents by `scripts/extract_vectors.py`:

| Prefix | Source |
|---|---|
| `ssf-` | [OpenID Shared Signals Framework 1.0 Final](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html) |
| `caep-` | [OpenID CAEP 1.0 Final](https://openid.net/specs/openid-caep-1_0-final.html) |
| `risc-` | [OpenID RISC 1.0 Final](https://openid.net/specs/openid-risc-1_0-final.html) |
| `rfc9493-` | [RFC 9493](https://www.rfc-editor.org/rfc/rfc9493) Subject Identifiers for SETs |
| `rfc8936-` | [RFC 8936](https://www.rfc-editor.org/rfc/rfc8936) Poll-Based SET Delivery |

File names are `<spec>-fig<NN>-<kind>.json` (figure number in the source) or
`<spec>-sec<section>-<kind>.json` for examples outside a numbered figure. `<kind>` says which
model the file parses as (`set`, `subject`, `transmitter-config`, `stream-config`, ...).
`matching/ssf-8.1.3.1.json` holds the three subject-matching examples of SSF 1.0 Section 8.1.3.1
with the expected result.

Manual fixes (the source example is not valid JSON or not standalone):

* `risc-fig02-set.json`: RISC 1.0 Figure 2 has a trailing comma after `"sub"`; removed.
* `ssf-fig01-jwt-claims.json`, `ssf-fig02-jwt-claims.json`: SSF Figures 1 and 2 are bare
  `"sub_id": {...}` members; wrapped in an object.

Known oddities kept as published: SSF Figure 13 has `iat` 15203800012 (an extra digit), SSF Figure
42 uses the non-registered subject format `phone` (parsed as a proprietary format), RFC 9493
Figure 3 has no `jti`.

The OpenID Foundation grants a copyright licence to reproduce the specifications for implementation
purposes (see the Notices section of each spec). The RFC examples are covered by the IETF Trust
licence for code components.
