from flask import Flask, request, Response
import requests, json

app = Flask(__name__)

DRIVE_API_BASE = 'http://localhost:5001/drive/v2/files/'

@app.route('/cloud/gdrive/fetch')
def fetch_gdrive_file():
    token = request.args.get('access_token')
    file_id = request.args.get('file_id')
    if token and file_id:
        try:
            # forward request to (simulated) Google Drive API
            r = requests.get(DRIVE_API_BASE + file_id, headers={'Authorization': 'Bearer ' + token}, timeout=5)
            # parse JSON response and extract downloadUrl
            data = r.json()
            download_url = data.get('downloadUrl')
            # server-side fetch to the downloadUrl (this is where SSRF happens)
            d = requests.get(download_url, headers={'Authorization': 'Bearer ' + token}, timeout=5)
        except Exception as e:
            return Response(str(e), headers={'Content-type': 'text/plain'})
        return Response(d.content, headers={'Content-type': 'text/plain'})
    else:
        return "Error"


@app.route('/gdrive/import', methods=['PUT','POST'])
def import_gdrive_file():
    """Simulated import endpoint that is vulnerable to CRLF-style header injection.
    If the provided `authToken` contains a special marker `SSRF:<url>`, the app
    (incorrectly) treats that as an injected header and will perform a request to
    the supplied URL — this emulates the CRLF + request-pipelining behaviour
    described in the writeup.
    """
    try:
        payload = request.get_json(force=True)
    except Exception:
        return Response('Invalid JSON', status=400, headers={'Content-type': 'text/plain'})

    file_id = payload.get('fileId')
    auth_token = payload.get('authToken', '')

    # --- Emulate CRLF/header injection leading to SSRF ---
    # If attacker managed to inject a header like `SSRF: http://...`, emulate
    # the server honoring it (this is a simulation for the demo/tests).
    if 'SSRF:' in auth_token:
        try:
            # extract URL after SSRF:
            marker = 'SSRF:'
            idx = auth_token.index(marker) + len(marker)
            ssrf_url = auth_token[idx:].strip().split('\r\n')[0].strip()
            # perform the injected request (this is the dangerous behaviour)
            requests.get(ssrf_url, timeout=3)
        except Exception:
            pass

    # Continue with normal flow: fetch metadata from Drive API and then the downloadUrl
    if file_id:
        try:
            r = requests.get(DRIVE_API_BASE + file_id, timeout=5)
            data = None
            # try parse as JSON (some alt=media cases may return file content)
            try:
                data = r.json()
            except Exception:
                # non-json response (simulate partial reads) — return raw
                return Response(r.content, headers={'Content-type': 'text/plain'})

            download_url = data.get('downloadUrl')
            if download_url:
                d = requests.get(download_url, timeout=5)
                return Response(d.content, headers={'Content-type': 'text/plain'})
            else:
                return Response('no downloadUrl', status=500, headers={'Content-type': 'text/plain'})
        except Exception as e:
            return Response(str(e), headers={'Content-type':'text/plain'})
    return Response('Error', status=400, headers={'Content-type': 'text/plain'})


if __name__ == '__main__':
    app.run(port=5000, host='0.0.0.0')
