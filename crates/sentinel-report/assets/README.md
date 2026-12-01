# Dashboard brand assets

The SynapCores logo was supplied by the project owner. The PNG is preserved
unchanged. Its data URL is a byte-for-byte base64 encoding embedded at compile
time so live and exported reports need no external image requests.

Original PNG SHA-256: `682ce74552bd08b9ad303a0b6b7ef9374de52be547d41cbd507b3a081833bace`.

To refresh the encoding after an approved logo replacement:

```sh
python3 - <<'ENCODE'
from pathlib import Path
import base64
assets = Path('crates/sentinel-report/assets')
(assets / 'synapcores-logo.data-url').write_text(
    'data:image/png;base64,' + base64.b64encode((assets / 'synapcores-logo.png').read_bytes()).decode()
)
ENCODE
```
