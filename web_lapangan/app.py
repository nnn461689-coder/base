import os
import hashlib
from datetime import datetime, date, time, timedelta
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash
import mysql.connector
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-secret-key-praktikum-sbd")

DB_CONFIG = {
    "host": os.environ.get("DB_HOST", "127.0.0.1"),
    "port": int(os.environ.get("DB_PORT", "3306")),
    "user": os.environ.get("DB_USER", "root"),
    "password": os.environ.get("DB_PASSWORD", ""),
    "database": os.environ.get("DB_NAME", "db_penyewaan_lapangan"),
}


def get_db():
    conn = mysql.connector.connect(**DB_CONFIG)
    conn.autocommit = False
    return conn


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def role_required(*allowed_groups):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = session.get("user")
            if not user:
                return redirect(url_for("login"))
            if user["group"] not in allowed_groups:
                flash("Akses ditolak untuk peran akun Anda.", "danger")
                return redirect(url_for("dashboard"))
            return view(*args, **kwargs)
        return wrapped
    return decorator


def verify_petugas_password(plain_password: str, stored_hash: str) -> bool:
    if not stored_hash:
        return False
    if stored_hash.startswith(("scrypt:", "pbkdf2:")):
        return check_password_hash(stored_hash, plain_password)
    sha256_hex = hashlib.sha256(plain_password.encode("utf-8")).hexdigest()
    return sha256_hex == stored_hash.lower()


def cek_bentrok_q1(cur, id_lapangan: int, tanggal_main: date, jam_mulai_str: str, durasi_jam: int):
    jam_mulai_norm = jam_mulai_str if len(jam_mulai_str) == 8 else f"{jam_mulai_str}:00"
    cur.execute(
        """
        SELECT 'PEMESANAN' AS jenis_bentrok, p.id_pemesanan AS ref_id, p.status
        FROM detail_sewa_lapangan d
        JOIN pemesanan p ON p.id_pemesanan = d.id_pemesanan
        WHERE d.id_lapangan = %s
          AND p.tanggal_main = %s
          AND p.status NOT IN ('DIBATALKAN', 'KEDALUWARSA')
          AND d.jam_mulai < ADDTIME(%s, SEC_TO_TIME(%s * 3600))
          AND ADDTIME(d.jam_mulai, SEC_TO_TIME(d.durasi_jam * 3600)) > %s
        UNION ALL
        SELECT 'PEMELIHARAAN' AS jenis_bentrok, m.id_pemeliharaan AS ref_id, m.status
        FROM pemeliharaan m
        WHERE m.id_lapangan = %s
          AND m.status IN ('DIJADWALKAN', 'BERLANGSUNG')
          AND m.tanggal_mulai < TIMESTAMPADD(HOUR, %s, TIMESTAMP(%s, %s))
          AND m.tanggal_selesai > TIMESTAMP(%s, %s)
        """,
        (
            id_lapangan, tanggal_main, jam_mulai_norm, durasi_jam, jam_mulai_norm,
            id_lapangan, durasi_jam, tanggal_main, jam_mulai_norm, tanggal_main, jam_mulai_norm,
        ),
    )
    return cur.fetchall()


def cari_tarif(cur, id_jenis_lapangan: int, tanggal_main: date, jam_mulai_norm: str):
    tipe_hari = "WEEKEND" if tanggal_main.weekday() in (5, 6) else "WEEKDAY"
    cur.execute(
        """
        SELECT id_tarif, harga_per_jam
        FROM tarif
        WHERE id_jenis_lapangan = %s
          AND tipe_hari = %s
          AND jam_mulai <= %s
          AND jam_selesai > %s
        ORDER BY berlaku_mulai DESC, id_tarif DESC
        LIMIT 1
        """,
        (id_jenis_lapangan, tipe_hari, jam_mulai_norm, jam_mulai_norm),
    )
    return cur.fetchone()


@app.route("/")
def index():
    if "user" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        account_type = request.form.get("account_type", "staff")
        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "").strip()

        conn = get_db()
        cur = conn.cursor(dictionary=True)
        try:
            if account_type == "pelanggan":
                cur.execute(
                    "SELECT id_pelanggan, nama, no_hp, email FROM pelanggan WHERE no_hp = %s",
                    (identifier,),
                )
                row = cur.fetchone()
                if not row:
                    flash("Akun pelanggan tidak ditemukan (cek No. HP).", "danger")
                    return render_template("login.html")

                session["user"] = {
                    "group": "pelanggan",
                    "role": "PELANGGAN",
                    "id": row["id_pelanggan"],
                    "nama": row["nama"],
                    "username": row["no_hp"],
                }
                flash(f"Selamat datang, {row['nama']} (Pelanggan).", "success")
                return redirect(url_for("dashboard"))

            cur.execute(
                """
                SELECT id_petugas, nama, username, password_hash, peran, status_aktif
                FROM petugas
                WHERE username = %s
                """,
                (identifier,),
            )
            row = cur.fetchone()
            if not row or not row["status_aktif"]:
                flash("Username tidak ditemukan atau akun nonaktif.", "danger")
                return render_template("login.html")

            if not verify_petugas_password(password, row["password_hash"]):
                flash("Password salah.", "danger")
                return render_template("login.html")

            peran = row["peran"]
            if account_type == "admin" and peran not in ("ADMIN", "MANAJER"):
                flash("Akun ini bukan Admin/Manajer.", "danger")
                return render_template("login.html")
            if account_type == "staff" and peran not in ("KASIR", "TEKNISI"):
                flash("Akun ini bukan Staff (Kasir/Teknisi).", "danger")
                return render_template("login.html")

            group = "admin" if peran in ("ADMIN", "MANAJER") else "staff"
            session["user"] = {
                "group": group,
                "role": peran,
                "id": row["id_petugas"],
                "nama": row["nama"],
                "username": row["username"],
            }
            flash(f"Login berhasil sebagai {row['nama']} ({peran}).", "success")
            return redirect(url_for("dashboard"))
        finally:
            cur.close()
            conn.close()

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        nama = request.form.get("nama", "").strip()
        no_hp = request.form.get("no_hp", "").strip()
        email = request.form.get("email", "").strip() or None
        alamat = request.form.get("alamat", "").strip() or None
        jenis_identitas = request.form.get("jenis_identitas", "KTP")
        nomor_identitas = request.form.get("nomor_identitas", "").strip()

        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                """
                INSERT INTO pelanggan
                  (nama, no_hp, email, alamat, jenis_identitas, nomor_identitas, tanggal_registrasi)
                VALUES (%s, %s, %s, %s, %s, %s, CURDATE())
                """,
                (nama, no_hp, email, alamat, jenis_identitas, nomor_identitas),
            )
            conn.commit()
            flash("Registrasi pelanggan berhasil. Silakan login dengan No. HP.", "success")
            return redirect(url_for("login"))
        except mysql.connector.Error as err:
            conn.rollback()
            flash(f"Gagal registrasi: {err.msg}", "danger")
        finally:
            cur.close()
            conn.close()

    return render_template("register.html")


@app.route("/logout")
def logout():
    session.pop("user", None)
    flash("Anda telah logout.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    user = session["user"]
    hari_ini = date.today()
    tanggal_min = hari_ini.isoformat()
    tanggal_max = (hari_ini + timedelta(days=30)).isoformat()

    conn = get_db()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute(
            """
            SELECT l.id_lapangan, l.kode_lapangan, l.nama_lapangan, j.nama_jenis, l.permukaan, l.status
            FROM lapangan l
            JOIN jenis_lapangan j ON j.id_jenis_lapangan = l.id_jenis_lapangan
            ORDER BY l.kode_lapangan
            """
        )
        lapangan = cur.fetchall()

        if user["group"] == "pelanggan":
            cur.execute(
                """
                SELECT pm.id_pemesanan, pm.tanggal_main, pm.status,
                       COALESCE(SUM(d.harga_per_jam * d.durasi_jam), 0) AS biaya_lapangan
                FROM pemesanan pm
                LEFT JOIN detail_sewa_lapangan d ON d.id_pemesanan = pm.id_pemesanan
                WHERE pm.id_pelanggan = %s
                GROUP BY pm.id_pemesanan, pm.tanggal_main, pm.status
                ORDER BY pm.tanggal_main DESC
                """,
                (user["id"],),
            )
            pesanan = cur.fetchall()
            pemeliharaan = []
            petugas_list = []
            pelanggan_list = []
        else:
            cur.execute(
                """
                SELECT pm.id_pemesanan, pl.nama AS pelanggan, pm.tanggal_main, pm.status,
                       pt.nama AS petugas
                FROM pemesanan pm
                JOIN pelanggan pl ON pl.id_pelanggan = pm.id_pelanggan
                JOIN petugas pt ON pt.id_petugas = pm.id_petugas
                ORDER BY pm.id_pemesanan DESC
                LIMIT 20
                """
            )
            pesanan = cur.fetchall()

            cur.execute(
                """
                SELECT m.id_pemeliharaan, l.kode_lapangan, pt.nama AS teknisi,
                       m.jenis, m.tanggal_mulai, m.tanggal_selesai, m.status, m.uraian
                FROM pemeliharaan m
                JOIN lapangan l ON l.id_lapangan = m.id_lapangan
                JOIN petugas pt ON pt.id_petugas = m.id_petugas
                ORDER BY m.tanggal_mulai DESC
                LIMIT 20
                """
            )
            pemeliharaan = cur.fetchall()

            cur.execute("SELECT id_petugas, nama, username, peran, status_aktif FROM petugas ORDER BY id_petugas")
            petugas_list = cur.fetchall()

            cur.execute("SELECT id_pelanggan, nama, no_hp FROM pelanggan ORDER BY nama")
            pelanggan_list = cur.fetchall()

        return render_template(
            "dashboard.html",
            user=user,
            lapangan=lapangan,
            pesanan=pesanan,
            pemeliharaan=pemeliharaan,
            petugas_list=petugas_list,
            pelanggan_list=pelanggan_list,
            tanggal_min=tanggal_min,
            tanggal_max=tanggal_max,
        )
    finally:
        cur.close()
        conn.close()


@app.route("/booking", methods=["POST"])
@login_required
@role_required("staff")
def buat_pemesanan():
    user = session["user"]
    if user["role"] != "KASIR":
        flash("Hanya STAFF (KASIR) yang dapat membuat pemesanan baru.", "danger")
        return redirect(url_for("dashboard"))

    try:
        id_pelanggan = int(request.form["id_pelanggan"])
        id_lapangan = int(request.form["id_lapangan"])
        durasi_jam = int(request.form["durasi_jam"])
        tanggal_main = date.fromisoformat(request.form["tanggal_main"])
        jam_mulai = request.form["jam_mulai"].strip()
    except (KeyError, ValueError):
        flash("Input pemesanan tidak valid.", "danger")
        return redirect(url_for("dashboard"))

    if not (1 <= durasi_jam <= 4):
        flash("Durasi sewa lapangan harus 1 sampai 4 jam.", "danger")
        return redirect(url_for("dashboard"))

    hari_ini = date.today()
    if not (hari_ini <= tanggal_main <= hari_ini + timedelta(days=30)):
        flash("Tanggal main harus antara hari ini dan 30 hari ke depan.", "danger")
        return redirect(url_for("dashboard"))

    jam_mulai_norm = jam_mulai if len(jam_mulai) == 8 else f"{jam_mulai}:00"

    conn = get_db()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute(
            "SELECT id_lapangan, id_jenis_lapangan, status FROM lapangan WHERE id_lapangan = %s",
            (id_lapangan,),
        )
        lap = cur.fetchone()
        if not lap or lap["status"] != "AKTIF":
            conn.rollback()
            flash("Lapangan tidak ditemukan atau tidak berstatus AKTIF.", "danger")
            return redirect(url_for("dashboard"))

        bentrok = cek_bentrok_q1(cur, id_lapangan, tanggal_main, jam_mulai_norm, durasi_jam)
        if bentrok:
            conn.rollback()
            ringkas = ", ".join(f"{b['jenis_bentrok']} #{b['ref_id']} ({b['status']})" for b in bentrok)
            flash(f"Jadwal bentrok (Q1): {ringkas}.", "danger")
            return redirect(url_for("dashboard"))

        tarif_row = cari_tarif(cur, lap["id_jenis_lapangan"], tanggal_main, jam_mulai_norm)
        if not tarif_row:
            conn.rollback()
            flash("Tarif untuk tanggal/jam tersebut belum tersedia.", "danger")
            return redirect(url_for("dashboard"))

        cur.execute(
            """
            INSERT INTO pemesanan
              (id_pelanggan, id_petugas, tanggal_pemesanan, tanggal_main, status)
            VALUES (%s, %s, %s, %s, 'MENUNGGU_PEMBAYARAN')
            """,
            (id_pelanggan, user["id"], datetime.now(), tanggal_main),
        )
        id_pemesanan = cur.lastrowid

        cur.execute(
            """
            INSERT INTO detail_sewa_lapangan
              (id_pemesanan, id_lapangan, id_tarif, jam_mulai, durasi_jam, harga_per_jam)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (
                id_pemesanan,
                id_lapangan,
                tarif_row["id_tarif"],
                jam_mulai_norm,
                durasi_jam,
                tarif_row["harga_per_jam"],
            ),
        )
        conn.commit()
        flash(f"Pemesanan #{id_pemesanan} berhasil dibuat (MENUNGGU_PEMBAYARAN).", "success")
    except mysql.connector.Error as err:
        conn.rollback()
        flash(f"Gagal menyimpan pemesanan: {err.msg}", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("dashboard"))


@app.route("/pembayaran", methods=["POST"])
@login_required
@role_required("staff")
def catat_pembayaran():
    user = session["user"]
    if user["role"] != "KASIR":
        flash("Hanya STAFF (KASIR) yang dapat mencatat pembayaran.", "danger")
        return redirect(url_for("dashboard"))

    try:
        id_pemesanan = int(request.form["id_pemesanan"])
        jenis = request.form["jenis_pembayaran"].strip()
        metode = request.form["metode"].strip()
        nominal = float(request.form["nominal"])
    except (KeyError, ValueError):
        flash("Input pembayaran tidak valid.", "danger")
        return redirect(url_for("dashboard"))

    if jenis not in ("DP", "PELUNASAN", "LUNAS") or metode not in ("TUNAI", "TRANSFER", "QRIS", "E-WALLET"):
        flash("Jenis atau metode pembayaran tidak valid.", "danger")
        return redirect(url_for("dashboard"))

    if nominal <= 0:
        flash("Nominal pembayaran harus lebih dari 0.", "danger")
        return redirect(url_for("dashboard"))

    conn = get_db()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute(
            """
            SELECT p.id_pemesanan, p.tanggal_pemesanan, p.status,
                   COALESCE(lap.biaya_lapangan, 0) + COALESCE(alt.biaya_peralatan, 0) AS total_tagihan,
                   COALESCE(bay.total_dibayar, 0) AS total_dibayar
            FROM pemesanan p
            LEFT JOIN (
              SELECT id_pemesanan, SUM(harga_per_jam * durasi_jam) AS biaya_lapangan
              FROM detail_sewa_lapangan GROUP BY id_pemesanan
            ) lap ON lap.id_pemesanan = p.id_pemesanan
            LEFT JOIN (
              SELECT id_pemesanan, SUM(harga_per_jam * jumlah * durasi_jam) AS biaya_peralatan
              FROM detail_sewa_peralatan GROUP BY id_pemesanan
            ) alt ON alt.id_pemesanan = p.id_pemesanan
            LEFT JOIN (
              SELECT id_pemesanan, SUM(nominal) AS total_dibayar
              FROM pembayaran GROUP BY id_pemesanan
            ) bay ON bay.id_pemesanan = p.id_pemesanan
            WHERE p.id_pemesanan = %s
            """,
            (id_pemesanan,),
        )
        pesanan = cur.fetchone()
        if not pesanan:
            conn.rollback()
            flash("Pemesanan tidak ditemukan.", "danger")
            return redirect(url_for("dashboard"))

        if pesanan["status"] in ("DIBATALKAN", "KEDALUWARSA", "SELESAI"):
            conn.rollback()
            flash(f"Pemesanan berstatus {pesanan['status']} tidak bisa dibayar.", "danger")
            return redirect(url_for("dashboard"))

        total_tagihan = float(pesanan["total_tagihan"])
        total_baru = float(pesanan["total_dibayar"]) + nominal

        if jenis == "DP" and pesanan["total_dibayar"] == 0:
            elapsed = datetime.now() - pesanan["tanggal_pemesanan"]
            if elapsed > timedelta(hours=2):
                conn.rollback()
                flash("Batas waktu DP 2 jam sudah terlewati.", "danger")
                return redirect(url_for("dashboard"))
            if nominal < 0.5 * total_tagihan:
                conn.rollback()
                flash("DP minimal 50% dari total tagihan.", "danger")
                return redirect(url_for("dashboard"))

        if total_baru > total_tagihan:
            conn.rollback()
            flash("Total pembayaran melebihi tagihan.", "danger")
            return redirect(url_for("dashboard"))

        cur.execute(
            """
            INSERT INTO pembayaran
              (id_pemesanan, id_petugas, tanggal_bayar, jenis_pembayaran, metode, nominal)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (id_pemesanan, user["id"], datetime.now(), jenis, metode, nominal),
        )

        status_baru = "TERKONFIRMASI" if total_baru >= total_tagihan or jenis in ("DP", "LUNAS") else pesanan["status"]
        if jenis == "PELUNASAN" and total_baru >= total_tagihan:
            status_baru = "TERKONFIRMASI"

        cur.execute(
            "UPDATE pemesanan SET status = %s WHERE id_pemesanan = %s",
            (status_baru, id_pemesanan),
        )
        conn.commit()
        flash(f"Pembayaran #{id_pemesanan} sebesar Rp {nominal:,.0f} berhasil dicatat.", "success")
    except mysql.connector.Error as err:
        conn.rollback()
        flash(f"Gagal mencatat pembayaran: {err.msg}", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("dashboard"))


@app.route("/pembatalan", methods=["POST"])
@login_required
@role_required("staff")
def catat_pembatalan():
    user = session["user"]
    if user["role"] != "KASIR":
        flash("Hanya STAFF (KASIR) yang dapat mencatat pembatalan.", "danger")
        return redirect(url_for("dashboard"))

    try:
        id_pemesanan = int(request.form["id_pemesanan"])
        alasan = request.form["alasan"].strip()
        metode_refund = request.form["metode_refund"].strip()
        batal_perusahaan = request.form.get("batal_perusahaan") == "1"
    except (KeyError, ValueError):
        flash("Input pembatalan tidak valid.", "danger")
        return redirect(url_for("dashboard"))

    if not alasan:
        flash("Alasan pembatalan wajib diisi.", "danger")
        return redirect(url_for("dashboard"))

    if metode_refund not in ("TUNAI", "TRANSFER", "QRIS", "E-WALLET"):
        flash("Metode refund tidak valid.", "danger")
        return redirect(url_for("dashboard"))

    conn = get_db()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute(
            """
            SELECT p.id_pemesanan, p.tanggal_main, p.status,
                   COALESCE(MIN(d.jam_mulai), '00:00:00') AS jam_mulai,
                   COALESCE(SUM(pb.nominal), 0) AS total_dibayar
            FROM pemesanan p
            LEFT JOIN detail_sewa_lapangan d ON d.id_pemesanan = p.id_pemesanan
            LEFT JOIN pembayaran pb ON pb.id_pemesanan = p.id_pemesanan
            WHERE p.id_pemesanan = %s
            GROUP BY p.id_pemesanan, p.tanggal_main, p.status
            """,
            (id_pemesanan,),
        )
        pesanan = cur.fetchone()
        if not pesanan:
            conn.rollback()
            flash("Pemesanan tidak ditemukan.", "danger")
            return redirect(url_for("dashboard"))

        if pesanan["status"] in ("DIBATALKAN", "KEDALUWARSA", "SELESAI"):
            conn.rollback()
            flash(f"Pemesanan berstatus {pesanan['status']} tidak dapat dibatalkan.", "danger")
            return redirect(url_for("dashboard"))

        cur.execute("SELECT id_pembatalan FROM pembatalan WHERE id_pemesanan = %s", (id_pemesanan,))
        if cur.fetchone():
            conn.rollback()
            flash("Pemesanan ini sudah pernah dibatalkan.", "danger")
            return redirect(url_for("dashboard"))

        waktu_batal = datetime.now()
        jam_mulai_td = pesanan["jam_mulai"]
        if isinstance(jam_mulai_td, timedelta):
            jam_mulai_time = (datetime.min + jam_mulai_td).time()
        elif isinstance(jam_mulai_td, time):
            jam_mulai_time = jam_mulai_td
        elif isinstance(jam_mulai_td, str):
            parts = [int(p) for p in jam_mulai_td.split(":")]
            jam_mulai_time = time(
                parts[0],
                parts[1] if len(parts) > 1 else 0,
                parts[2] if len(parts) > 2 else 0,
            )
        else:
            jam_mulai_time = time(0, 0, 0)

        waktu_main = datetime.combine(pesanan["tanggal_main"], jam_mulai_time)
        selisih_jam = (waktu_main - waktu_batal).total_seconds() / 3600.0

        if batal_perusahaan or selisih_jam >= 48:
            persen_refund = 100
        elif selisih_jam >= 24:
            persen_refund = 50
        else:
            persen_refund = 0

        total_dibayar = float(pesanan["total_dibayar"])
        nominal_refund = round(total_dibayar * persen_refund / 100.0, 2)

        cur.execute(
            """
            INSERT INTO pembatalan
              (id_pemesanan, id_petugas, tanggal_batal, alasan, persen_refund, nominal_refund, metode_refund)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (id_pemesanan, user["id"], waktu_batal, alasan, persen_refund, nominal_refund, metode_refund),
        )
        cur.execute(
            "UPDATE pemesanan SET status = 'DIBATALKAN' WHERE id_pemesanan = %s",
            (id_pemesanan,),
        )
        conn.commit()
        flash(
            f"Pemesanan #{id_pemesanan} dibatalkan. Refund {persen_refund}% = Rp {nominal_refund:,.0f} ({metode_refund}).",
            "warning",
        )
    except mysql.connector.Error as err:
        conn.rollback()
        flash(f"Gagal mencatat pembatalan: {err.msg}", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("dashboard"))


@app.route("/pemeliharaan/<int:id_pemeliharaan>/status", methods=["POST"])
@login_required
@role_required("staff", "admin")
def update_pemeliharaan(id_pemeliharaan):
    status_baru = request.form.get("status")
    if status_baru not in ("DIJADWALKAN", "BERLANGSUNG", "SELESAI"):
        flash("Status tidak valid.", "danger")
        return redirect(url_for("dashboard"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "UPDATE pemeliharaan SET status = %s WHERE id_pemeliharaan = %s",
            (status_baru, id_pemeliharaan),
        )
        conn.commit()
        flash("Status pemeliharaan diperbarui.", "success")
    except mysql.connector.Error as err:
        conn.rollback()
        flash(f"Gagal update: {err.msg}", "danger")
    finally:
        cur.close()
        conn.close()
    return redirect(url_for("dashboard"))


@app.route("/admin/petugas", methods=["POST"])
@login_required
@role_required("admin")
def tambah_petugas():
    if session["user"]["role"] != "ADMIN":
        flash("Hanya peran ADMIN yang boleh menambah akun petugas.", "danger")
        return redirect(url_for("dashboard"))

    nama = request.form.get("nama", "").strip()
    username = request.form.get("username", "").strip()
    no_hp = request.form.get("no_hp", "").strip()
    peran = request.form.get("peran", "KASIR")
    password = request.form.get("password", "ContohSandi#1")
    pw_hash = generate_password_hash(password)

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO petugas (nama, username, password_hash, no_hp, peran, status_aktif)
            VALUES (%s, %s, %s, %s, %s, 1)
            """,
            (nama, username, pw_hash, no_hp, peran),
        )
        conn.commit()
        flash(f"Akun {username} ({peran}) berhasil dibuat.", "success")
    except mysql.connector.Error as err:
        conn.rollback()
        flash(f"Gagal membuat akun: {err.msg}", "danger")
    finally:
        cur.close()
        conn.close()
    return redirect(url_for("dashboard"))


@app.route("/admin/petugas/<int:id_petugas>/password", methods=["POST"])
@login_required
@role_required("admin")
def ganti_password_petugas(id_petugas):
    if session["user"]["role"] != "ADMIN":
        flash("Hanya peran ADMIN yang boleh mengganti kata sandi petugas.", "danger")
        return redirect(url_for("dashboard"))

    password_baru = request.form.get("password_baru", "").strip()
    if len(password_baru) < 6:
        flash("Kata sandi baru minimal 6 karakter.", "danger")
        return redirect(url_for("dashboard"))

    pw_hash = generate_password_hash(password_baru)
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "UPDATE petugas SET password_hash = %s WHERE id_petugas = %s",
            (pw_hash, id_petugas),
        )
        if cur.rowcount == 0:
            conn.rollback()
            flash("Akun petugas tidak ditemukan.", "danger")
            return redirect(url_for("dashboard"))
        conn.commit()
        flash(f"Kata sandi petugas #{id_petugas} berhasil diganti.", "success")
    except mysql.connector.Error as err:
        conn.rollback()
        flash(f"Gagal mengganti kata sandi: {err.msg}", "danger")
    finally:
        cur.close()
        conn.close()
    return redirect(url_for("dashboard"))


@app.route("/admin/petugas/<int:id_petugas>/hapus", methods=["POST"])
@login_required
@role_required("admin")
def hapus_petugas(id_petugas):
    if session["user"]["role"] != "ADMIN":
        flash("Hanya peran ADMIN yang boleh menghapus akun petugas.", "danger")
        return redirect(url_for("dashboard"))

    if session["user"]["id"] == id_petugas:
        flash("Anda tidak dapat menghapus akun ADMIN yang sedang dipakai login.", "danger")
        return redirect(url_for("dashboard"))

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM petugas WHERE id_petugas = %s", (id_petugas,))
        if cur.rowcount == 0:
            conn.rollback()
            flash("Akun petugas tidak ditemukan.", "danger")
            return redirect(url_for("dashboard"))
        conn.commit()
        flash(f"Akun petugas #{id_petugas} berhasil dihapus.", "warning")
    except mysql.connector.Error as err:
        conn.rollback()
        if err.errno == 1451:
            flash(
                "Akun tidak bisa dihapus karena masih terkait dengan riwayat transaksi/pemeliharaan (FK RESTRICT).",
                "danger",
            )
        else:
            flash(f"Gagal menghapus akun: {err.msg}", "danger")
    finally:
        cur.close()
        conn.close()
    return redirect(url_for("dashboard"))


@app.route("/laporan")
@login_required
@role_required("admin")
def laporan():
    conn = get_db()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute(
            """
            SELECT p.id_pemesanan, pl.nama AS pelanggan, p.tanggal_main, p.status,
                   COALESCE(lap.biaya_lapangan,0) AS biaya_lapangan,
                   COALESCE(alt.biaya_peralatan,0) AS biaya_peralatan,
                   COALESCE(lap.biaya_lapangan,0) + COALESCE(alt.biaya_peralatan,0) AS total_tagihan,
                   COALESCE(bay.total_dibayar,0) AS total_dibayar,
                   COALESCE(lap.biaya_lapangan,0) + COALESCE(alt.biaya_peralatan,0) - COALESCE(bay.total_dibayar,0) AS sisa
            FROM pemesanan p
            JOIN pelanggan pl ON pl.id_pelanggan = p.id_pelanggan
            LEFT JOIN (SELECT id_pemesanan, SUM(harga_per_jam * durasi_jam) AS biaya_lapangan FROM detail_sewa_lapangan GROUP BY id_pemesanan) lap ON lap.id_pemesanan = p.id_pemesanan
            LEFT JOIN (SELECT id_pemesanan, SUM(harga_per_jam * jumlah * durasi_jam) AS biaya_peralatan FROM detail_sewa_peralatan GROUP BY id_pemesanan) alt ON alt.id_pemesanan = p.id_pemesanan
            LEFT JOIN (SELECT id_pemesanan, SUM(nominal) AS total_dibayar FROM pembayaran GROUP BY id_pemesanan) bay ON bay.id_pemesanan = p.id_pemesanan
            ORDER BY p.id_pemesanan
            """
        )
        l3 = cur.fetchall()

        cur.execute(
            """
            WITH kas AS (
              SELECT DATE(tanggal_bayar) AS tanggal, nominal AS nilai FROM pembayaran
              UNION ALL
              SELECT DATE(tanggal_batal), -nominal_refund FROM pembatalan
            )
            SELECT DATE_FORMAT(tanggal, '%Y-%m') AS bulan, SUM(nilai) AS pendapatan_bersih
            FROM kas GROUP BY DATE_FORMAT(tanggal, '%Y-%m') ORDER BY bulan
            """
        )
        l7_bulanan = cur.fetchall()
        return render_template("laporan.html", l3=l3, l7_bulanan=l7_bulanan)
    finally:
        cur.close()
        conn.close()


if __name__ == "__main__":
    app.run(debug=True, port=5000)
