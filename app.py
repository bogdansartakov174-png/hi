from flask import Flask, request, redirect, url_for, render_template_string
import sqlite3
import ipaddress
from datetime import datetime

app = Flask(__name__)
DB_NAME = "network_filter.db"


def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            dst_ip TEXT NOT NULL,
            protocol TEXT NOT NULL,
            port_from INTEGER NOT NULL,
            port_to INTEGER NOT NULL,
            description TEXT,
            created_at TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS connection_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            src_ip TEXT NOT NULL,
            dst_ip TEXT NOT NULL,
            protocol TEXT NOT NULL,
            port INTEGER NOT NULL,
            result TEXT NOT NULL,
            rule_id TEXT,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def seed_rules():
    conn = get_db()
    count = conn.execute("SELECT COUNT(*) AS c FROM rules").fetchone()["c"]
    if count == 0:
        demo = [
            ("ALLOW", "192.168.1.0/24", "ANY", "TCP", 80, 80, "Разрешить HTTP из локальной сети"),
            ("ALLOW", "192.168.1.0/24", "ANY", "TCP", 443, 443, "Разрешить HTTPS из локальной сети"),
            ("DENY", "10.0.0.5", "ANY", "TCP", 22, 22, "Запретить SSH с подозрительного IP"),
            ("DENY", "ANY", "ANY", "TCP", 23, 23, "Запретить Telnet для всех"),
        ]
        for r in demo:
            conn.execute("""
                INSERT INTO rules(action, src_ip, dst_ip, protocol, port_from, port_to, description, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (*r, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    conn.commit()
    conn.close()


def ip_matches(ip_value, rule_value):
    if rule_value.upper() == "ANY":
        return True
    try:
        if "/" in rule_value:
            return ipaddress.ip_address(ip_value) in ipaddress.ip_network(rule_value, strict=False)
        return ipaddress.ip_address(ip_value) == ipaddress.ip_address(rule_value)
    except ValueError:
        return False


def protocol_matches(protocol_value, rule_protocol):
    return rule_protocol.upper() == "ANY" or protocol_value.upper() == rule_protocol.upper()


def port_matches(port_value, port_from, port_to):
    return int(port_from) <= int(port_value) <= int(port_to)


def evaluate_connection(src_ip, dst_ip, protocol, port):
    conn = get_db()
    rules = conn.execute("SELECT * FROM rules ORDER BY id ASC").fetchall()

    for rule in rules:
        if (ip_matches(src_ip, rule["src_ip"]) and
                ip_matches(dst_ip, rule["dst_ip"]) and
                protocol_matches(protocol, rule["protocol"]) and
                port_matches(port, rule["port_from"], rule["port_to"])):
            result = rule["action"]
            rule_id = str(rule["id"])
            write_log(conn, src_ip, dst_ip, protocol, port, result, rule_id)
            conn.close()
            return result, rule

    result = "DENY"
    write_log(conn, src_ip, dst_ip, protocol, port, result, "DEFAULT")
    conn.close()
    return result, None


def write_log(conn, src_ip, dst_ip, protocol, port, result, rule_id):
    conn.execute("""
        INSERT INTO connection_logs(src_ip, dst_ip, protocol, port, result, rule_id, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        src_ip, dst_ip, protocol.upper(), int(port), result, rule_id,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))
    conn.commit()


BASE = """
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<title>{{ title }}</title>
<style>
    body { font-family: Arial, sans-serif; background:#f4f6f8; margin:0; }
    .box { width: 1100px; margin: 30px auto; background:white; padding:25px;
           border-radius:12px; box-shadow:0 0 10px rgba(0,0,0,.1); }
    h1 { color:#1f2937; }
    a { color:#2563eb; margin-right:15px; text-decoration:none; }
    input, select { padding:9px; margin:5px; border:1px solid #cbd5e1; border-radius:6px; }
    button { padding:10px 15px; background:#2563eb; color:white; border:0; border-radius:6px; }
    table { border-collapse: collapse; width: 100%; margin-top:15px; }
    th, td { border:1px solid #cbd5e1; padding:8px; text-align:left; }
    th { background:#dbeafe; }
    .allow { background:#dcfce7; padding:12px; border-radius:8px; }
    .deny { background:#fee2e2; padding:12px; border-radius:8px; }
    .note { background:#e0f2fe; padding:12px; border-radius:8px; }
</style>
</head>
<body>
<div class="box">
{{ content|safe }}
</div>
</body>
</html>
"""


def page(title, content):
    return render_template_string(BASE, title=title, content=content)


@app.route("/")
def index():
    content = """
    <h1>Система фильтрации сетевых подключений по правилам</h1>
    <div class="note">
    Учебное приложение проверяет сетевое подключение по набору правил ALLOW/DENY.
    Это безопасная имитация межсетевого экрана, предназначенная для практической работы.
    </div>
    <p><a href="/rules">Правила фильтрации</a>
       <a href="/check">Проверить подключение</a>
       <a href="/logs">Журнал событий</a></p>
    """
    return page("Главная", content)


@app.route("/rules", methods=["GET", "POST"])
def rules():
    conn = get_db()
    if request.method == "POST":
        action = request.form.get("action")
        src_ip = request.form.get("src_ip", "ANY").strip() or "ANY"
        dst_ip = request.form.get("dst_ip", "ANY").strip() or "ANY"
        protocol = request.form.get("protocol")
        port_from = int(request.form.get("port_from", 0))
        port_to = int(request.form.get("port_to", port_from))
        description = request.form.get("description", "")
        conn.execute("""
            INSERT INTO rules(action, src_ip, dst_ip, protocol, port_from, port_to, description, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (action, src_ip, dst_ip, protocol, port_from, port_to, description,
              datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()
        return redirect(url_for("rules"))

    all_rules = conn.execute("SELECT * FROM rules ORDER BY id ASC").fetchall()
    conn.close()

    rows = ""
    for r in all_rules:
        rows += f"""
        <tr>
            <td>{r['id']}</td><td>{r['action']}</td><td>{r['src_ip']}</td>
            <td>{r['dst_ip']}</td><td>{r['protocol']}</td>
            <td>{r['port_from']}-{r['port_to']}</td><td>{r['description']}</td>
            <td><a href='/delete_rule/{r['id']}'>Удалить</a></td>
        </tr>
        """

    content = f"""
    <h1>Правила фильтрации</h1>
    <p><a href='/'>Главная</a> <a href='/check'>Проверить подключение</a> <a href='/logs'>Журнал</a></p>
    <form method="post">
        <select name="action"><option>ALLOW</option><option>DENY</option></select>
        <input name="src_ip" placeholder="Источник: 192.168.1.0/24 или ANY">
        <input name="dst_ip" placeholder="Назначение: 10.10.10.10 или ANY">
        <select name="protocol"><option>TCP</option><option>UDP</option><option>ANY</option></select>
        <input name="port_from" type="number" placeholder="Порт от" required>
        <input name="port_to" type="number" placeholder="Порт до" required>
        <input name="description" placeholder="Описание правила">
        <button type="submit">Добавить правило</button>
    </form>
    <table>
        <tr><th>ID</th><th>Действие</th><th>Источник</th><th>Назначение</th>
        <th>Протокол</th><th>Порты</th><th>Описание</th><th>Операция</th></tr>
        {rows}
    </table>
    """
    return page("Правила", content)


@app.route("/delete_rule/<int:rule_id>")
def delete_rule(rule_id):
    conn = get_db()
    conn.execute("DELETE FROM rules WHERE id = ?", (rule_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("rules"))


@app.route("/check", methods=["GET", "POST"])
def check():
    result_html = ""
    if request.method == "POST":
        src_ip = request.form.get("src_ip", "").strip()
        dst_ip = request.form.get("dst_ip", "").strip()
        protocol = request.form.get("protocol", "TCP")
        port = request.form.get("port", "0")
        result, rule = evaluate_connection(src_ip, dst_ip, protocol, int(port))
        if result == "ALLOW":
            result_html = f"<div class='allow'>Подключение разрешено. Сработало правило №{rule['id']}.</div>"
        else:
            rid = rule['id'] if rule else 'DEFAULT'
            result_html = f"<div class='deny'>Подключение заблокировано. Сработало правило: {rid}.</div>"

    content = f"""
    <h1>Проверка сетевого подключения</h1>
    <p><a href='/'>Главная</a> <a href='/rules'>Правила</a> <a href='/logs'>Журнал</a></p>
    {result_html}
    <form method="post">
        <input name="src_ip" placeholder="IP источника, например 192.168.1.10" required>
        <input name="dst_ip" placeholder="IP назначения, например 8.8.8.8" required>
        <select name="protocol"><option>TCP</option><option>UDP</option></select>
        <input name="port" type="number" placeholder="Порт, например 80" required>
        <button type="submit">Проверить</button>
    </form>
    """
    return page("Проверка", content)


@app.route("/logs")
def logs():
    conn = get_db()
    events = conn.execute("SELECT * FROM connection_logs ORDER BY id DESC LIMIT 50").fetchall()
    conn.close()
    rows = ""
    for e in events:
        rows += f"""
        <tr><td>{e['id']}</td><td>{e['src_ip']}</td><td>{e['dst_ip']}</td>
        <td>{e['protocol']}</td><td>{e['port']}</td><td>{e['result']}</td>
        <td>{e['rule_id']}</td><td>{e['created_at']}</td></tr>
        """
    content = f"""
    <h1>Журнал событий фильтрации</h1>
    <p><a href='/'>Главная</a> <a href='/rules'>Правила</a> <a href='/check'>Проверка</a></p>
    <table>
        <tr><th>ID</th><th>Источник</th><th>Назначение</th><th>Протокол</th>
        <th>Порт</th><th>Результат</th><th>Правило</th><th>Время</th></tr>
        {rows}
    </table>
    """
    return page("Журнал", content)


if __name__ == "__main__":
    init_db()
    seed_rules()
    app.run(debug=True)
