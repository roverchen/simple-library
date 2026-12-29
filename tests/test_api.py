"""API 整合測試：真 HTTP 打本機伺服器（臨時資料庫、隨機 port）。

涵蓋登入/登出、未登入拒絕、圖書與成員建立、借還書主流程與錯誤路徑、
教職員權限邊界、靜態檔案白名單。只用標準函式庫，與專案本身一致。

執行（repo 根目錄）：
    python3 -m unittest discover -s tests -v
"""

import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import server


class ApiTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmpdir.name, "library.db")
        server.init_db(cls.db_path)
        cls._orig_db_path = server.DB_PATH
        server.DB_PATH = cls.db_path
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.httpd.daemon_threads = True
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        server.DB_PATH = cls._orig_db_path
        cls.tmpdir.cleanup()

    def setUp(self):
        # 登入限流以 IP 計，測試共用 127.0.0.1，逐測清除避免互相干擾。
        with server._lock:
            server._login_attempts.clear()

    # -- helpers ---------------------------------------------------------
    def request(self, method, path, body=None, cookie=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Content-Type": "application/json"}
        if cookie:
            headers["Cookie"] = cookie
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError):
            data = {}
        return resp.status, data, dict(resp.getheaders())

    def login(self, username, password):
        status, data, headers = self.request(
            "POST", "/api/login", {"username": username, "password": password}
        )
        self.assertEqual(status, 200, data)
        set_cookie = headers.get("Set-Cookie", "")
        self.assertIn("sid=", set_cookie)
        self.assertIn("HttpOnly", set_cookie)
        return set_cookie.split(";")[0], data

    def admin_cookie(self):
        cookie, _ = self.login(server.DEFAULT_ADMIN_USERNAME, server.DEFAULT_PASSWORD)
        return cookie

    # -- auth ------------------------------------------------------------
    def test_health_and_unauthenticated_rejected(self):
        status, data, _ = self.request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(data.get("ok"))

        status, data, _ = self.request("GET", "/api/session")
        self.assertEqual(status, 200)
        self.assertFalse(data.get("authenticated"))

        status, _, _ = self.request("GET", "/api/state")
        self.assertEqual(status, 401)

        status, _, _ = self.request("POST", "/api/loan", {"barcode": "X", "action": "借書"})
        self.assertEqual(status, 401)

    def test_login_wrong_password_then_success_and_logout(self):
        status, _, _ = self.request(
            "POST", "/api/login",
            {"username": server.DEFAULT_ADMIN_USERNAME, "password": "wrong-password"},
        )
        self.assertEqual(status, 401)

        cookie, data = self.login(server.DEFAULT_ADMIN_USERNAME, server.DEFAULT_PASSWORD)
        self.assertTrue(data.get("ok"))

        status, data, _ = self.request("GET", "/api/session", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertTrue(data.get("authenticated"))

        status, _, _ = self.request("POST", "/api/logout", {}, cookie=cookie)
        self.assertEqual(status, 200)

        status, data, _ = self.request("GET", "/api/session", cookie=cookie)
        self.assertFalse(data.get("authenticated"))
        status, _, _ = self.request("GET", "/api/state", cookie=cookie)
        self.assertEqual(status, 401)

    # -- core flow ---------------------------------------------------------
    def test_book_member_loan_return_flow(self):
        cookie = self.admin_cookie()

        status, data, _ = self.request(
            "PUT", "/api/books/TEST-B001",
            {"title": "測試繪本", "publisher": "測試出版社", "price": 300},
            cookie=cookie,
        )
        self.assertEqual(status, 200, data)

        status, data, _ = self.request("GET", "/api/books/TEST-B001", cookie=cookie)
        self.assertEqual(status, 200, data)
        book = data.get("book") or data
        self.assertEqual(book.get("title"), "測試繪本")
        self.assertEqual(book.get("status"), "在館")

        status, data, _ = self.request(
            "POST", "/api/members",
            {"name": "測試小明", "className": server.DEFAULT_CLASSES[0]},
            cookie=cookie,
        )
        self.assertEqual(status, 200, data)

        loan = {
            "barcode": "TEST-B001",
            "action": "借書",
            "className": server.DEFAULT_CLASSES[0],
            "userName": "測試小明",
            "memberType": "student",
        }
        status, data, _ = self.request("POST", "/api/loan", loan, cookie=cookie)
        self.assertEqual(status, 200, data)

        status, data, _ = self.request("GET", "/api/books/TEST-B001", cookie=cookie)
        book = data.get("book") or data
        self.assertEqual(book.get("status"), "借出")

        # 同一本書不可重複借出
        status, _, _ = self.request("POST", "/api/loan", loan, cookie=cookie)
        self.assertGreaterEqual(status, 400)

        status, data, _ = self.request(
            "POST", "/api/loan",
            {"barcode": "TEST-B001", "action": "還書",
             "className": server.DEFAULT_CLASSES[0], "userName": "測試小明"},
            cookie=cookie,
        )
        self.assertEqual(status, 200, data)

        status, data, _ = self.request("GET", "/api/books/TEST-B001", cookie=cookie)
        book = data.get("book") or data
        self.assertEqual(book.get("status"), "在館")

    def test_return_by_book_barcode_only(self):
        """還書只需掃書條碼：不送借閱人（或送錯成員）都記實際借閱人。"""
        cookie = self.admin_cookie()
        cls_name = server.DEFAULT_CLASSES[0]

        status, data, _ = self.request(
            "PUT", "/api/books/TEST-B101",
            {"title": "只掃書還書測試", "publisher": "測試出版社"},
            cookie=cookie,
        )
        self.assertEqual(status, 200, data)
        status, data, _ = self.request(
            "POST", "/api/members",
            {"name": "測試小華", "className": cls_name},
            cookie=cookie,
        )
        self.assertEqual(status, 200, data)

        loan = {"barcode": "TEST-B101", "action": "借書",
                "className": cls_name, "userName": "測試小華",
                "memberType": "student"}
        status, data, _ = self.request("POST", "/api/loan", loan, cookie=cookie)
        self.assertEqual(status, 200, data)

        # 只送書條碼還書，不送借閱人
        status, data, _ = self.request(
            "POST", "/api/loan",
            {"barcode": "TEST-B101", "action": "還書"},
            cookie=cookie,
        )
        self.assertEqual(status, 200, data)
        self.assertEqual(data["book"]["status"], "在館")
        self.assertEqual(data["log"]["userName"], "測試小華")
        self.assertEqual(data["log"]["className"], cls_name)

        # 前端欄位殘留操作者／上一位成員時，紀錄仍記實際借閱人
        status, data, _ = self.request("POST", "/api/loan", loan, cookie=cookie)
        self.assertEqual(status, 200, data)
        status, data, _ = self.request(
            "POST", "/api/loan",
            {"barcode": "TEST-B101", "action": "還書",
             "className": "", "userName": "操作者本人"},
            cookie=cookie,
        )
        self.assertEqual(status, 200, data)
        self.assertEqual(data["log"]["userName"], "測試小華")
        self.assertEqual(data["log"]["className"], cls_name)

    def test_backup_time_default_and_inventory_subtotals(self):
        """會議決議：備份時間預設 17:50；清冊附來源／書籍分類金額小計。"""
        cookie = self.admin_cookie()

        status, data, _ = self.request("GET", "/api/settings/backup", cookie=cookie)
        self.assertEqual(status, 200, data)
        self.assertEqual(data.get("backupTime"), "17:50")

        for barcode, category, price in (
            ("TEST-B201", "A", 300),
            ("TEST-B202", "A", 200),
            ("TEST-B203", "D", 500),
        ):
            status, data, _ = self.request(
                "PUT", "/api/books/" + barcode,
                {"title": "小計測試" + barcode, "category": category,
                 "source": "自購", "price": price, "usefulLife": 5},
                cookie=cookie,
            )
            self.assertEqual(status, 200, data)

        status, data, _ = self.request(
            "GET", "/api/report/inventory.pdf?kind=all&format=json", cookie=cookie)
        self.assertEqual(status, 200, data)
        # 最後一列標記總金額，使用年限欄位存在
        self.assertIn("使用年限", data["columns"])
        self.assertEqual(data["rows"][-1][0], "合計")
        tables = {t["title"]: t for t in data.get("extraTables", [])}
        self.assertIn("來源分類金額小計", tables)
        self.assertIn("書籍分類金額小計", tables)
        cat_rows = {r[0]: r for r in tables["書籍分類金額小計"]["rows"]}
        self.assertEqual(cat_rows["A 語文與故事"][1:], ["2", "500"])
        self.assertEqual(cat_rows["D 自然與科學"][1:], ["1", "500"])

        # 報廢清冊同樣有分類小計與最後總金額列
        status, data, _ = self.request(
            "GET", "/api/report/inventory.pdf?kind=scrap&format=json", cookie=cookie)
        self.assertEqual(status, 200, data)
        titles = [t["title"] for t in data.get("extraTables", [])]
        self.assertIn("書籍分類金額小計", titles)
        self.assertEqual(data["rows"][-1][0], "合計")

    def test_loan_validation_errors(self):
        cookie = self.admin_cookie()

        status, _, _ = self.request(
            "POST", "/api/loan", {"barcode": "TEST-B001", "action": "亂借"}, cookie=cookie
        )
        self.assertEqual(status, 400)

        status, _, _ = self.request(
            "POST", "/api/loan",
            {"barcode": "NO-SUCH-BOOK", "action": "借書",
             "className": server.DEFAULT_CLASSES[0], "userName": "測試小明"},
            cookie=cookie,
        )
        self.assertGreaterEqual(status, 400)

        status, _, _ = self.request(
            "PUT", "/api/books/TEST-B002", {"publisher": "缺書名"}, cookie=cookie
        )
        self.assertEqual(status, 400)

    # -- permissions -------------------------------------------------------
    def test_teacher_permission_boundary(self):
        cookie = self.admin_cookie()
        status, data, _ = self.request(
            "POST", "/api/members",
            {"name": "測試老師", "staff": True, "role": "teacher",
             "canLoan": True, "canMember": False, "canBook": False,
             "canConfig": False, "canReport": False},
            cookie=cookie,
        )
        self.assertEqual(status, 200, data)
        username = (data.get("account") or {}).get("username")
        self.assertTrue(username)

        teacher_cookie, _ = self.login(username, server.DEFAULT_PASSWORD)

        # 無圖書權限：不可新增圖書
        status, _, _ = self.request(
            "PUT", "/api/books/TEST-B003", {"title": "不該成功"}, cookie=teacher_cookie
        )
        self.assertEqual(status, 403)

        # 非管理員：不可改班級、不可觸發系統更新
        status, _, _ = self.request(
            "PUT", "/api/classes", {"classes": server.DEFAULT_CLASSES}, cookie=teacher_cookie
        )
        self.assertEqual(status, 403)

        status, _, _ = self.request(
            "POST", "/api/update/apply", {}, cookie=teacher_cookie
        )
        self.assertEqual(status, 403)

    # -- static allowlist ----------------------------------------------------
    def test_static_allowlist_over_http(self):
        status, _, _ = self.request("GET", "/")
        self.assertEqual(status, 200)
        for path in ("/server.py", "/qr.py", "/data/library.db", "/update.sh"):
            status, _, _ = self.request("GET", path)
            self.assertEqual(status, 404, path)


if __name__ == "__main__":
    unittest.main()
