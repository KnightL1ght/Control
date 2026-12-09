# Control Community Blocklists

Open-source, community-maintained blocklists for **Control**. Subscribe to any list directly from the **Community Lists** tab using its GitHub URL (both `github.com/.../blob/...` and `raw.githubusercontent.com/...` work).

## Supported Format
Each line may be:
- A domain: `example.com`
- A hosts-file entry: `0.0.0.0 example.com` or `127.0.0.1 example.com`
- An Adblock/Pi-hole entry: `||example.com^`
- A Control keyword (blocks URL paths, search queries, and browser tab titles): `kw:shorts` or `*reels*`
- Comments starting with `#`, `!`, or `//`

## Contributing
1. Fork this repo.
2. Add verified domains or `kw:` keywords to the appropriate `.txt` file (alphabetical, lowercase, no duplicates, no benign false positives).
3. Open a Pull Request — everyone subscribed to that list gets updates automatically on their next sync interval.
