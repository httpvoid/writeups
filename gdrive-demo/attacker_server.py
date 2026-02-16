from flask import Flask, request

app = Flask(__name__)

# store received requests so tests can assert on them
received_requests = []

@app.route('/pwn', methods=['GET','POST'])
def pwn():
    info = {
        'method': request.method,
        'headers': dict(request.headers),
        'body': None
    }
    try:
        body = request.get_data(as_text=True)
        if body:
            info['body'] = body
    except Exception:
        pass

    # append to in-memory list and also print for console visibility
    received_requests.append(info)
    print('*** Attacker server received request:', info)
    return 'attacker received', 200

@app.route('/')
def index():
    return 'attacker server alive', 200

@app.route('/__requests__')
def list_requests():
    # return the captured requests as JSON for test inspection
    try:
        from flask import jsonify
        return jsonify(received_requests), 200
    except Exception:
        return '[]', 200


@app.route('/__clear__', methods=['POST'])
def clear_requests():
    received_requests.clear()
    return 'ok', 200

if __name__ == '__main__':
    app.run(port=7000, host='0.0.0.0')
