from flask import Flask, request
import sqlite3

app = Flask(__name__)

@app.route('/users')
def get_user():
    username = request.args.get('username')
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    # Vulnerable query – unsanitized input
    query = f"SELECT * FROM users WHERE username = '{username}'"
    result = cursor.execute(query).fetchall()
    return {'users': result}

if __name__ == '__main__':
    app.run(debug=True)
