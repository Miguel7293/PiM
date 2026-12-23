# PoM check catalog

`catalog.json` describes the checks that PoM may send to a disposable copy of an
application, and what each response must look like. It is embedded in the binary.
There is no way to load another catalog from the command line, the API or the
environment.

**The catalog is empty.** This package only has the format, the loading rules and
the decision. It sends nothing.

## How an entry is reviewed

1. **A person approves the check before it is written into the catalog**: the
   advisory, what would be sent and why it is harmless.
2. **One at a time.** Each entry is its own change and its own review. Entries are
   never added in bulk or generated.
3. **Never written or chosen by a model.** A model may not write an entry, fill in
   one of its fields, or decide which one is used.
4. The reviewer reads the sources, confirms that both requests do only what
   `harmless` says, and tests each listed version, with and without the flaw.
5. The reviewer signs with `reviewed_by` and `reviewed`. Any later change to the
   entry needs a new review and a new date.

A check must only make the marker appear or not. It must not read data, change
or delete anything, run commands, exhaust resources or contact other systems. If
the effect cannot be shown that way, there is no entry.

`TestEmbeddedCatalogIsEmpty` fails when the first entry is added. Removing it is
part of approving that entry, so that the decision is visible in the review.

## Fields

All are required except `headers`, and `content_type` and `body` in a `GET`.

| Field | Content |
| --- | --- |
| `id` | Lower case code, unique. It is what `findings.Validation.Check` records. |
| `advisory` | GitHub advisory, `GHSA-...`. One entry per advisory and package. |
| `ecosystem` | `npm`. |
| `package` | Package name as published. |
| `versions` | Exact versions the check was reviewed for. No ranges. |
| `control`, `check` | A `request` and what to `expect` of its response. |
| `request.method` | `GET` or `POST`. |
| `request.headers` | List of `name` and `value`. Only `Accept`, `Accept-Language` and `User-Agent`. |
| `request.content_type` | `application/json`, `application/x-www-form-urlencoded` or `text/plain`. Only with `POST`. |
| `request.body` | Text of at most 4 KiB. Only with `POST`. |
| `expect.statuses` | HTTP codes accepted, from 200 to 599. |
| `expect.marker` | `present` or `absent`. |
| `proves_reached` | `true` if the control response demonstrates that the code of the package ran. |
| `harmless` | Why the check cannot do damage. |
| `sources` | `https` URLs that support the check. |
| `reviewed_by` | The person who approved the entry. |
| `reviewed` | Day of the approval in UTC, `YYYY-MM-DD`. |

There is no field for a URL, host or path: the route comes from the authorization.
Allowing another header or content type is a change in the code.

The only gap in a request is `{{marker}}`, at most once, in the body or in a header
value. It is replaced with a random marker. The check must carry it, and so must a
control that expects it.

Control and check never share a marker: each request carries its own, and what is
expected of a response is always about the marker of its request. The marker of the
control is also looked for in the response to the check. If it is there and the one
of the check is not, the application repeated something from before, such as a cached
response, which says nothing about the check: the result is `inconclusive`, whether
`expect.marker` is `present` or `absent`.

Loading is strict: an unknown, repeated, empty or out of range field rejects the
whole catalog. So do two requests that are the same, and expectations that a page
unrelated to the package could meet:

- `control` and `check` cannot both expect `absent`.
- `proves_reached` can only be `true` if `control` expects `present`.

## Result

| Control | Check | Result |
| --- | --- | --- |
| As expected | As expected | `confirmed` |
| As expected | Expected status, marker of the control and not its own | `inconclusive`: `check_repeats_control` |
| As expected | Expected status, marker not as expected, `proves_reached` | `refuted` |
| As expected | Expected status, marker not as expected | `inconclusive`: `reach_not_proven` |
| As expected | Another status, with or without the marker | `inconclusive`: `check_unexpected_status` |
| As expected | No response | `inconclusive`: `check_missing` |
| Marker not as expected | Any | `inconclusive`: `control_unexpected_marker` |
| Another status | Any | `inconclusive`: `control_unexpected_status` |
| No response | Any | `inconclusive`: `control_missing` |

Unless it says otherwise, the marker is the one of that request, and the row of
`check_repeats_control` goes before the others with an expected status.

An entry that is not valid gives `invalid_entry`. A marker that is missing or
malformed, or two that are the same, give `invalid_marker`.
A response that was not read whole counts as no response. `refuted` means only that
the effect did not happen in that copy; it does not mean "safe".

## Example

`testdata/example.json` has an invented package and advisory, and its check is that
a text is returned as it was sent. It is only for the tests and must never be in
`catalog.json`.
