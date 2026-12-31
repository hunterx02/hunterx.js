# hunterx.js

Finds endpoints, parameters and secrets in JavaScript files. Python 3.10+, no dependencies.

By [hunterx96](https://hackerone.com/hunterx96)

## Usage

```bash
python3 hunterx.py -url https://target.com/app.js          # one JS file
python3 hunterx.py -file list.txt                          # many JS files
python3 hunterx.py -file list.txt -out output.txt          # and save (.json also works)

python3 hunterx.py -p https://target.com/ --source-maps    # every script a page loads
python3 hunterx.py -f ./downloaded-js/                     # local files, no requests
python3 hunterx.py -f app.js --analyze                     # what the code does, see below
python3 hunterx.py -url URL -H "Cookie: session=..."       # logged in
```

URLs without `http://` or `https://` are fetched over https.

It downloads 10 files at once. If a program limits request rates, slow it down: `-t 2 --delay 0.5`.

Run `python3 hunterx.py -h` for all options.

## Features

- Endpoints: full URLs, paths, API routes and template strings (`/users/${id}` becomes `/users/{var}`), and paths joined with `+` or `.concat()`
- Parameters from query strings, `URLSearchParams` / `FormData` calls and request bodies, including minified variable names
- Known key formats, plus `apiKey = "..."` style values that look random
- Line number for every result
- Original source code recovered from source maps
- Stays on the page's own host unless you add `--allow-host`
- Your headers and cookies only go to the sites you name with `-url`, `-file` or `-p`, not to CDNs or redirect targets
- Secrets are masked in the terminal. Files saved with `-o` contain them in full.

### `--analyze`

Adds, for each file:

- Requests with their method and parameters (`PUT /users/{id} [role]`)
- Code worth reading by hand: HTML written from variables, sanitizer bypasses, `eval`, message listeners, redirects
- Role names and browser storage keys
- JS files the site loads later that you have not scanned yet

These are places to look, not confirmed vulnerabilities.

## Limits

It matches patterns and does not run the JavaScript, so it misses some URLs that are built at run time and can report false positives. A key it finds is not proof of a vulnerability: Google API keys, for example, are often meant to be public.

Tests: `python -m pytest`

Only use it on targets you are authorised to test.

## License

[MIT](LICENSE)
