from flask import Flask, request, jsonify, render_template_string
import sqlite3
import os

app = Flask(__name__)

# Keep a persistent connection alive so the shared in-memory DB tables
# don't disappear between requests (SQLite drops the in-process DB when
# the last connection to it is closed).
_DB_CONN = sqlite3.connect("file::memory:?cache=shared", uri=True, check_same_thread=False)

def init_db():
    cursor = _DB_CONN.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS posts (id INTEGER PRIMARY KEY, title TEXT, content TEXT)''')
    # Populate mock data only on first run
    cursor.execute("DELETE FROM users")
    cursor.execute("DELETE FROM posts")
    cursor.execute("INSERT INTO users (username, password, role) VALUES ('admin', 'Th3_Sup3r_S3cr3t_M4st3rP4ss!', 'superuser')")
    cursor.execute("INSERT INTO users (username, password, role) VALUES ('johndoe', 'password123', 'author')")
    cursor.execute("INSERT INTO posts (title, content) VALUES ('Welcome to the Dev Blog', 'We just launched our new secure portal!')")
    cursor.execute("INSERT INTO posts (title, content) VALUES ('Network Security 101', 'Always sanitize your database queries!')")
    _DB_CONN.commit()

init_db()


HTML = """
<html>
    <head><title>Guardian Tech Blog</title></head>
    <body style="font-family: sans-serif; padding: 20px;">
        <h1>Welcome to the Guardian Tech Blog!</h1>
        <form method="GET" action="/search">
            <input type="text" name="q" placeholder="Search posts...">
            <input type="submit">
        </form>
        <hr>
        <h3>Recent Posts:</h3>
        <ul>
            {% for p in posts %}
                <li><b>{{ p[0] }}</b>: {{ p[1] }}</li>
            {% endfor %}
        </ul>
        <hr>
        <h3>Leave a Comment:</h3>
        <form method="POST" action="/submit">
            <textarea name="comment" rows="3" cols="40"></textarea><br>
            <input type="submit">
        </form>
        <div id="comments">{{ comment_html | safe }}</div>
    </body>
</html>
"""

@app.route('/', methods=['GET'])
def index():
    conn = sqlite3.connect("file::memory:?cache=shared", uri=True)
    posts = conn.cursor().execute("SELECT title, content FROM posts").fetchall()
    return render_template_string(HTML, posts=posts, comment_html="")

@app.route('/search', methods=['GET'])
def search():
    q = request.args.get('q', '')
    conn = sqlite3.connect("file::memory:?cache=shared", uri=True)
    
    # Intentionally Vulnerable SQLi Block
    try:
        query_string = f"SELECT title, content FROM posts WHERE title LIKE '%{q}%'"
        results = conn.cursor().execute(query_string).fetchall()
    except Exception as e:
        return f"Database Error: {e}", 500
        
    return render_template_string(HTML, posts=results, comment_html="")

@app.route('/submit', methods=['POST'])
def submit():
    comment = request.form.get('comment', '')
    # Intentionally Vulnerable XSS Block (No sanitization!)
    posts = sqlite3.connect("file::memory:?cache=shared", uri=True).cursor().execute("SELECT title, content FROM posts").fetchall()
    return render_template_string(HTML, posts=posts, comment_html=f"<b>Latest Comment:</b> {comment}")

@app.route('/api/ping', methods=['GET'])
def ping():
    host = request.args.get('host', '127.0.0.1')
    # Intentionally Vulnerable Command Injection Block
    try:
        output = os.popen(f"ping -c 1 {host}").read()
        return f"<pre>{output}</pre>"
    except Exception as e:
        return str(e)

@app.route('/api/download', methods=['GET'])
def download():
    file = request.args.get('file', '')
    # Intentionally Vulnerable Path Traversal Block
    try:
        with open(os.path.join("/tmp", file), "r") as f:
            return f"<pre>{f.read()}</pre>"
    except Exception as e:
        return f"File Error: {e}", 404

# Dummy catch all for 404 tests
@app.route('/<path:path>', methods=['GET'])
def catch_all(path):
    return "Not Found", 404

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8005)
