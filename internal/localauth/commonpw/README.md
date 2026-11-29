# Common passwords

`list.txt.gz` is the list of common passwords that local accounts refuse (docs/design/local-auth.md,
decision 14): the 100,000 most frequent passwords of 14 to 128 characters in
`Passwords/Common-Credentials/xato-net-10-million-passwords.txt` of
[SecLists](https://github.com/danielmiessler/SecLists), commit `c205c36a445bff37f8e58a9ec829105cd4975c58`,
NFKC-normalised, lowercased and deduplicated, one per line, sorted.

Shorter passwords are left out because the length rule (at least 14 characters) refuses them anyway.

- SecLists is under the MIT license, copied in [`LICENSE-SecLists`](LICENSE-SecLists).
- The underlying passwords were published by Mark Burnett in 2015 and released into the public domain.

Both are compatible with Olympos's Apache-2.0 license.

Rebuild it (the 48 MB source file is not committed):

```bash
curl -fsSLO https://raw.githubusercontent.com/danielmiessler/SecLists/c205c36a445bff37f8e58a9ec829105cd4975c58/Passwords/Common-Credentials/xato-net-10-million-passwords.txt
go run ./internal/localauth/commonpw/gen.go xato-net-10-million-passwords.txt internal/localauth/commonpw/list.txt.gz
```
