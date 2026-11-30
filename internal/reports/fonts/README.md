# Report fonts

The fonts the report PDFs embed (`pdf.go`), the web UI's families. The static TTFs of the upstream releases,
unchanged; `SHA256SUMS` pins each file and `TestFontLicences` checks it, the SIL Open Font License 1.1 in its
name table and its licence text here.

| Files | Release | Archive SHA-256 | Licence |
|---|---|---|---|
| `Inter-Regular.ttf`, `Inter-SemiBold.ttf`, `Inter-Bold.ttf` (`extras/ttf/`) | [Inter 4.1](https://github.com/rsms/inter/releases/tag/v4.1), `Inter-4.1.zip` | `9883fdd4a49d4fb66bd8177ba6625ef9a64aa45899767dde3d36aa425756b11e` | `OFL-Inter.txt` |
| `SpaceGrotesk-Bold.ttf` (`ttf/static/`) | [Space Grotesk 2.0.0](https://github.com/floriankarsten/space-grotesk/releases/tag/2.0.0), `SpaceGrotesk-2.0.0.zip` | `53b415577d4139248555300710bea0d268c7a5be67b93de53b716a9736cabffd` | `OFL-SpaceGrotesk.txt` |
| `JetBrainsMono-Regular.ttf` (`fonts/ttf/`) | [JetBrains Mono 2.304](https://github.com/JetBrains/JetBrainsMono/releases/tag/v2.304), `JetBrainsMono-2.304.zip` | `6f6376c6ed2960ea8a963cd7387ec9d76e3f629125bc33d1fdcd7eb7012f7bbf` | `OFL-JetBrainsMono.txt` |

The image and the packages ship the licence texts in `/usr/share/doc/olympos-server/fonts/`. A new font or
version is a new template version: it changes what a snapshot renders to.
