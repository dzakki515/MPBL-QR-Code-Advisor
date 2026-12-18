#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import io
import datetime
from urllib.parse import urlparse

try:
    import qrcode
except ImportError:
    qrcode = None
    
if os.name == "nt":
    os.system("")
    
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

class Colors:
    """styling terminal Linux."""
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    UNDERLINE = "\033[4m"
    
    # Teks
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    
    # baground
    BG_RED = "\033[41m"
    BG_BLUE = "\033[44m"


# Nama file log
LOG_FILENAME = "qr_advisor_audit.log"


# ==============================================================================
# SKENARIO 
# ==============================================================================
SCENARIOS = {
    "1": {
        "title": "Poster Wi-Fi Gratis di Koridor Kampus",
        "category_tag": "Rogue Wi-Fi / Fake Access Certificate",
        "location": "Papan Pengumuman Koridor Perpustakaan & Gedung Kuliah",
        "narrative": (
            "Saat Anda terburu-buru mengerjakan tugas di koridor perpustakaan,\n"
            "Anda melihat poster menarik berlogo kampus dengan judul mencolok:\n"
            "\"AKSES WI-FI KAMPUS SUPER CEPAT & UNLIMITED TANPA LOGIN!\"\n"
            "Poster memuat QR Code besar dan instruksi:\n"
            "\"Pindai QR ini untuk terhubung ke wifi super cepat.\""
        ),
        "url": "http://wifi-kampus.net/wifi-gratis.apk",
        "context_notes": "Poster ditempel tanpa stempel resmi Biro TI/Kemahasiswaan."
    },
    "2": {
        "title": "QRIS Pembayaran Parkir Motor Kampus",
        "category_tag": "QRIS Tampering / Payment Spoofing",
        "location": "Gerbang Keluar Parkir Sepeda Motor Kampus",
        "narrative": (
            "Saat antrean kendaraan padat di gerbang keluar parkir motor kampus,\n"
            "terdapat stiker QR Code baru yang sengaja ditimpa di atas plang resmi:\n"
            "\"Bayar Parkir Cepat Tanpa Antri! Pindai QRIS & Bayar Langsung Rp 2.000.\"\n"
            "Namun tautan QR code tidak membuka aplikasi perbankan/e-wallet melainkan browser web."
        ),
        "url": "http://qris-parkir-pusat.net/pay",
        "context_notes": "Stiker fisik menutupi QR code resmi pengelola parkir."
    },
    "3": {
        "title": "Promo Diskon Kantin Kampus",
        "category_tag": "Official Campus Announcement",
        "location": "Majalah Dinding (Mading) Kantin Utama Fakultas",
        "narrative": (
            "Di mading kantin kampus, terpasang pengumuman resmi universitas:\n"
            "\"Program Subsidi Makan Sehat Mahasiswa: Diskon 50% di Seluruh Tenant Kantin.\"\n"
            "Poster menyediakan QR Code resmi untuk verifikasi nomor induk mahasiswa (NIM)."
        ),
        "url": "https://kantin.ac.id/promo",
        "context_notes": "Pengumuman resmi disahkan oleh bagian Kemahasiswaan & Kerjasama."
    }
}


# ==============================================================================
# FITUR 3 : FUNGSI ALGORITMA EVALUASI (DOUBLE SCORING)
# ==============================================================================
def evaluate_url_risk(url: str) -> dict:
    """
    Fungsi untuk membedah string URL dan menghitung skor risiko
    berdasarkan 3 parameter.
    """
    clean_url = url.strip()
    parsed = urlparse(clean_url)
    
    total_score = 0
    checks = []
    
    # -------------------------------------------------------------------------
    # PARAMETER 1: Pengecekan Protokol (Bobot: 30 Poin)
    # -------------------------------------------------------------------------
    scheme = parsed.scheme.lower()
    is_http = (scheme == "http") or clean_url.lower().startswith("http://")
    
    if is_http:
        score_proto = 30
        status_proto = True
        desc_proto = (
            "Protokol HTTP terdeteksi (+30 Poin). Protokol data tidak terenkripsi "
            ", rentan terhadap serangan sniffing dan Man-in-the-Middle."
        )
    else:
        score_proto = 0
        status_proto = False
        desc_proto = (
            "Protokol aman HTTPS digunakan (+0 Poin)."
        )
    
    total_score += score_proto
    checks.append({
        "name": "Pengecekan Protokol Enkripsi",
        "weight": 30,
        "score_earned": score_proto,
        "is_violation": status_proto,
        "detail": desc_proto
    })

    # -------------------------------------------------------------------------
    # PARAMETER 2: Validasi Domain (Bobot: 35 Poin)
    # -------------------------------------------------------------------------
    hostname = (parsed.hostname or parsed.netloc or "").lower()
    if not hostname and "://" in clean_url:
        hostname = clean_url.split("://")[1].split("/")[0].split(":")[0].lower()
    
    is_official_campus = hostname.endswith(".ac.id")
    is_external_spoof = not is_official_campus
    
    if is_external_spoof:
        score_domain = 35
        status_domain = True
        desc_domain = (
            f"Domain mencurigakan '{hostname}' terdeteksi (+35 Poin). Menggunakan domain eksternal "
            "alih-alih domain resmi kampus (.ac.id), terindikasi domain spoofing."
        )
    else:
        score_domain = 0
        status_domain = False
        desc_domain = (
            f"Domain terverifikasi '{hostname}' (+0 Poin). Menggunakan domain resmi institusi (.ac.id)."
        )

    total_score += score_domain
    checks.append({
        "name": "Validasi Domain Institusi (.ac.id)",
        "weight": 35,
        "score_earned": score_domain,
        "is_violation": status_domain,
        "detail": desc_domain
    })

    # -------------------------------------------------------------------------
    # PARAMETER 3: Deteksi Ekstensi File (Bobot: 35 Poin)
    # -------------------------------------------------------------------------
    path = parsed.path.lower()
    # Pengecekan url
    is_apk = path.endswith(".apk") or clean_url.lower().split("?")[0].endswith(".apk")
    
    if is_apk:
        score_ext = 35
        status_ext = True
        desc_ext = (
            "File installer Android (.apk) terdeteksi (+35 Poin). Indikasi kuat penyelundupan "
            "malware trojan/spyware."
        )
    else:
        score_ext = 0
        status_ext = False
        desc_ext = (
            "Bukan file instalasi .apk (+0 Poin). Tautan mengarah ke halaman web/portal dokumen biasa."
        )

    total_score += score_ext
    checks.append({
        "name": "Deteksi Ekstensi File Berbahaya (.apk)",
        "weight": 35,
        "score_earned": score_ext,
        "is_violation": status_ext,
        "detail": desc_ext
    })

    # -------------------------------------------------------------------------
    # FITUR 4: LOGIKA AMBANG BATAS (RISK THRESHOLD)
    # -------------------------------------------------------------------------
    # Kriteria Ambang Batas:
    # - Skor >= 70 : HIGH RISK (Sangat Berbahaya!)
    # - Skor 35 - 69: MEDIUM RISK (Waspada!)
    # - Skor <= 35  : LOW RISK (Aman / Risiko Rendah)
    if total_score >= 70:
        category = "HIGH RISK"
        badge = "SANGAT BERBAHAYA!"
        color = Colors.RED
        guidance = (
            "🚨 BAHAYA KRITIS: Tautan ini memenuhi indikator quishing tingkat tinggi!\n"
            "   JANGAN PERNAH mengunduh atau menginstal file .apk dari sumber tak resmi.\n"
            "   Tautan dapat mencuri kredensial, SMS OTP perbankan, atau mengambil alih perangkat."
        )
    elif total_score >= 35:
        category = "MEDIUM RISK"
        badge = "WASPADA / POTENSI ANCAMAN"
        color = Colors.YELLOW
        guidance = (
            "⚠️ PERINGATAN: Tautan mengandung anomali keamanan yang patut diwaspadai.\n"
            "   Hindari memasukkan informasi login atau data pribadi sebelum memverifikasi\n"
            "   keaslian tautan ke pihak kampus resmi."
        )
    else:
        category = "LOW RISK"
        badge = "AMAN / RISIKO RENDAH"
        color = Colors.GREEN
        guidance = (
            "✅ STATUS AMAN: Tautan menggunakan enkripsi standar dan domain resmi institusi.\n"
            "   Tetap terapkan kehati-hatian digital dasar saat beraktivitas di dunia maya."
        )

    return {
        "url": clean_url,
        "hostname": hostname,
        "total_score": total_score,
        "max_score": 100,
        "category": category,
        "badge": badge,
        "color": color,
        "checks": checks,
        "guidance": guidance,
        "is_http": is_http,
        "is_external_spoof": is_external_spoof,
        "is_apk": is_apk
    }


def evaluate_user_quiz(eval_result: dict, user_answers: dict) -> dict:
    """
    Mengevaluasi keakuratan jawaban pengguna terhadap 3 pertanyaan quiz
    Menghasilkan 'Skor Literasi Pengguna'
    """
    total_awareness_score = 0
    correct_count = 0
    questions_data = []

    # -------------------------------------------------------------------------
    # SOAL 1: Pengecekan Protokol (Bobot 30 Poin)
    # -------------------------------------------------------------------------
    q1_prompt = "Perhatikan URL tersebut. Apakah protokol yang digunakan sudah terenkripsi dan aman dari sniffing? (Y/T)"
    q1_fact_encrypted = not eval_result["is_http"]
    q1_correct_key = "Y" if q1_fact_encrypted else "T"
    q1_fact_text = "HTTPS (Protokol Terenkripsi)" if q1_fact_encrypted else "HTTP Protokol Tidak Terenkripsi"
    
    q1_user_raw = user_answers.get("q1", "").strip().upper()
    q1_user_ans = "Y" if q1_user_raw in ["Y", "YA"] else ("T" if q1_user_raw in ["T", "TIDAK"] else q1_user_raw)
    q1_is_correct = (q1_user_ans == q1_correct_key)
    
    if q1_is_correct:
        q1_score = 30
        correct_count += 1
        q1_feedback = "Analisis Tepat! Anda cermat memverifikasi protokol transmisi data."
        q1_reprimand = None
    else:
        q1_score = 0
        if q1_user_ans == "Y" and not q1_fact_encrypted:
            q1_reprimand = (
                "❌ TEGURAN PROTOKOL: Anda keliru menganggap tautan ini aman! URL ini menggunakan "
                "protokol 'http://'. Seluruh data kiriman tidak dienkripsi dan dapat "
                "disadap oleh siapa pun di jaringan Wi-Fi yang sama!"
            )
        else:
            q1_reprimand = (
                "⚠️ CATATAN PROTOKOL: Tautan ini sebenarnya telah menggunakan enkripsi 'https://'. "
            )
        q1_feedback = q1_reprimand

    total_awareness_score += q1_score
    questions_data.append({
        "num": 1,
        "parameter": "Protokol Transmisi (https)",
        "prompt": q1_prompt,
        "weight": 30,
        "user_answer": q1_user_ans,
        "correct_key": q1_correct_key,
        "fact_text": q1_fact_text,
        "is_correct": q1_is_correct,
        "score_earned": q1_score,
        "feedback": q1_feedback,
        "reprimand": q1_reprimand
    })

    # -------------------------------------------------------------------------
    # SOAL 2: Validasi Domain (Bobot 35 Poin)
    # -------------------------------------------------------------------------
    q2_prompt = "Apakah domain yang tertera merupakan domain resmi institusi pendidikan (.ac.id) (Y/T)"
    q2_fact_official = not eval_result["is_external_spoof"]
    q2_correct_key = "Y" if q2_fact_official else "T"
    q2_fact_text = f"Domain Resmi Institusi (.ac.id)" if q2_fact_official else f"Domain Tiruan/Eksternal ({eval_result['hostname']})"

    q2_user_raw = user_answers.get("q2", "").strip().upper()
    q2_user_ans = "Y" if q2_user_raw in ["Y", "YA"] else ("T" if q2_user_raw in ["T", "TIDAK"] else q2_user_raw)
    q2_is_correct = (q2_user_ans == q2_correct_key)

    if q2_is_correct:
        q2_score = 35
        correct_count += 1
        q2_feedback = "Analisis Tepat! Anda tidak terkecoh oleh nama domain tiruan."
        q2_reprimand = None
    else:
        q2_score = 0
        if q2_user_ans == "Y" and not q2_fact_official:
            q2_reprimand = (
                f"❌ TEGURAN DOMAIN: Anda tertipu nama domain tiruan! Domain '{eval_result['hostname']}' "
                "menggunakan ekstensi komersial/umum alih-alih domain kampus (.ac.id). "
                "Pelaku quishing sengaja memalsukan nama domain (Domain Spoofing) agar menyerupai portal kampus!"
            )
        else:
            q2_reprimand = (
                f"⚠️ CATATAN DOMAIN: Domain '{eval_result['hostname']}' adalah domain berakhiran '.ac.id' "
                "yang terdaftar resmi"
            )
        q2_feedback = q2_reprimand

    total_awareness_score += q2_score
    questions_data.append({
        "num": 2,
        "parameter": "Validasi Domain (.ac.id)",
        "prompt": q2_prompt,
        "weight": 35,
        "user_answer": q2_user_ans,
        "correct_key": q2_correct_key,
        "fact_text": q2_fact_text,
        "is_correct": q2_is_correct,
        "score_earned": q2_score,
        "feedback": q2_feedback,
        "reprimand": q2_reprimand
    })

    # -------------------------------------------------------------------------
    # SOAL 3: Deteksi Ekstensi File (Bobot 35 Poin)
    # -------------------------------------------------------------------------
    q3_prompt = "Apakah URL tersebut mencoba mengunduh file paket aplikasi (.apk) secara langsung? (Y/T)"
    q3_fact_apk = eval_result["is_apk"]
    q3_correct_key = "Y" if q3_fact_apk else "T"
    q3_fact_text = "File Installer Android (.apk)" if q3_fact_apk else "Bukan Berkas .apk (Halaman Web Biasa)"

    q3_user_raw = user_answers.get("q3", "").strip().upper()
    q3_user_ans = "Y" if q3_user_raw in ["Y", "YA"] else ("T" if q3_user_raw in ["T", "TIDAK"] else q3_user_raw)
    q3_is_correct = (q3_user_ans == q3_correct_key)

    if q3_is_correct:
        q3_score = 35
        correct_count += 1
        q3_feedback = "Analisis Tepat! Anda mengenali ada/tidaknya potensi unduhan file berbahaya."
        q3_reprimand = None
    else:
        q3_score = 0
        if q3_user_ans == "T" and q3_fact_apk:
            q3_reprimand = (
                "❌ TEGURAN EKSTENSI: Tautan ini berakhiran '.apk' "
                "yang otomatis mengunduh installer aplikasi Android ke ponsel Anda. Memasang file .apk "
                "adalah penyebab nomor 1 pencurian saldo m-banking dan SMS OTP!"
            )
        else:
            q3_reprimand = (
                "⚠️ CATATAN EKSTENSI: Tautan ini tidak mengunduh berkas .apk, melainkan hanya portal web standar."
            )
        q3_feedback = q3_reprimand

    total_awareness_score += q3_score
    questions_data.append({
        "num": 3,
        "parameter": "Deteksi Ekstensi File (.apk)",
        "prompt": q3_prompt,
        "weight": 35,
        "user_answer": q3_user_ans,
        "correct_key": q3_correct_key,
        "fact_text": q3_fact_text,
        "is_correct": q3_is_correct,
        "score_earned": q3_score,
        "feedback": q3_feedback,
        "reprimand": q3_reprimand
    })

    # Tingkat Kesadaran Pengguna 
    if total_awareness_score == 100:
        user_level = "CYBER DEFENDER"
        level_badge = "SANGAT TELITI & WASPADA"
        level_color = Colors.GREEN
    elif total_awareness_score >= 65:
        user_level = "AWARE"
        level_badge = "CUKUP WASPADA (Perlu Sedikit Peningkatan)"
        level_color = Colors.YELLOW
    elif total_awareness_score >= 30:
        user_level = "VULNERABLE"
        level_badge = "RENTAN TERHADAP MANIPULASI QUISHING"
        level_color = Colors.RED
    else:
        user_level = "HIGHLY VULNERABLE"
        level_badge = "SANGAT BERISIKO MENJADI KORBAN"
        level_color = Colors.RED

    return {
        "awareness_score": total_awareness_score,
        "max_awareness_score": 100,
        "correct_count": correct_count,
        "total_questions": 3,
        "user_level": user_level,
        "level_badge": level_badge,
        "level_color": level_color,
        "questions": questions_data
    }


def run_interactive_quiz(url: str, eval_result: dict) -> dict:
    """
    pertanyaan pengguna di terminal, lalu menghitung Skor Literasi Pengguna.
    """
    print("\n" + "=" * 70)
    print(f"{Colors.BOLD}{Colors.CYAN}🛡️  MINI-QUIZ LITERASI SIBER: ANALISIS TAUTAN QR CODE{Colors.RESET}")
    print("=" * 70)
    print(f"Uji ketelitian dan pemahaman Anda terhadap 3 parameter keamanan teknis.")
    print(f"Tautan yang Sedang Dianalisis:")
    print(f"   {Colors.YELLOW}{Colors.UNDERLINE}{url}{Colors.RESET}")
    print("-" * 70)
    print(f"{Colors.DIM}Jawablah 3 pertanyaan analisis berikut dengan 'Y' (Ya) atau 'T' (Tidak):{Colors.RESET}\n")

    user_answers = {}

    # Pertanyaan 1
    print(f"{Colors.BOLD}[Soal 1/3 - Pengecekan Protokol (Bobot 30 Poin)]{Colors.RESET}")
    print(f"\"Perhatikan URL tersebut. Apakah protokol yang digunakan sudah terenkripsi (https) dan aman dari sniffing? (Y/T)\"")
    while True:
        ans1 = input(f"{Colors.CYAN}Jawaban Anda [Y/T]: {Colors.RESET}").strip().upper()
        if ans1 in ["Y", "T", "YA", "TIDAK"]:
            user_answers["q1"] = "Y" if ans1 in ["Y", "YA"] else "T"
            break
        print(f"{Colors.RED}[!] Input tidak valid. Harap masukkan 'Y' (Ya) atau 'T' (Tidak).{Colors.RESET}")

    # Pertanyaan 2
    print(f"\n{Colors.BOLD}[Soal 2/3 - Validasi Domain (Bobot 35 Poin)]{Colors.RESET}")
    print(f"\"Apakah domain yang tertera merupakan domain resmi institusi pendidikan (.ac.id) alih-alih domain umum/spoofing? (Y/T)\"")
    while True:
        ans2 = input(f"{Colors.CYAN}Jawaban Anda [Y/T]: {Colors.RESET}").strip().upper()
        if ans2 in ["Y", "T", "YA", "TIDAK"]:
            user_answers["q2"] = "Y" if ans2 in ["Y", "YA"] else "T"
            break
        print(f"{Colors.RED}[!] Input tidak valid. Harap masukkan 'Y' (Ya) atau 'T' (Tidak).{Colors.RESET}")

    # Pertanyaan 3
    print(f"\n{Colors.BOLD}[Soal 3/3 - Deteksi Ekstensi File (Bobot 35 Poin)]{Colors.RESET}")
    print(f"\"Apakah URL tersebut mencoba mengunduh file paket aplikasi (.apk) secara langsung? (Y/T)\"")
    while True:
        ans3 = input(f"{Colors.CYAN}Jawaban Anda [Y/T]: {Colors.RESET}").strip().upper()
        if ans3 in ["Y", "T", "YA", "TIDAK"]:
            user_answers["q3"] = "Y" if ans3 in ["Y", "YA"] else "T"
            break
        print(f"{Colors.RED}[!] Input tidak valid. Harap masukkan 'Y' (Ya) atau 'T' (Tidak).{Colors.RESET}")

    # Hitung hasil analisis pengguna
    return evaluate_user_quiz(eval_result, user_answers)


# ==============================================================================
# FITUR 5: FILE HANDLING & INTEGRASI LOG LINUX
# ==============================================================================
def write_audit_log(
    scenario_title: str,
    user_action: str,
    eval_result: dict,
    log_path: str = LOG_FILENAME,
    quiz_result: dict = None
) -> bool:
    """
    Menyimpan riwayat hasil analisis simulasi secara otomatis ke dalam
    """
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    severity = "INFO"
    if eval_result["category"] == "HIGH RISK":
        severity = "CRITICAL"
    elif eval_result["category"] == "MEDIUM RISK":
        severity = "WARNING"

    check_lines = []
    for c in eval_result["checks"]:
        flag_status = "TERLANGGAR" if c["is_violation"] else "LOLOS"
        check_lines.append(f"    - {c['name']}: {flag_status} (+{c['score_earned']})")
    checks_str = "\n".join(check_lines)

    if quiz_result:
        user_score_str = f"{quiz_result['awareness_score']}/100"
        user_level_str = quiz_result["user_level"]
        accuracy_str = f"{quiz_result['correct_count']}/{quiz_result['total_questions']}"
        quiz_lines = []
        for q in quiz_result["questions"]:
            result = "BENAR" if q["is_correct"] else "SALAH"
            quiz_lines.append(f"    - Q{q['num']} {q['parameter']}: {result} (+{q['score_earned']})")
        quiz_str = "\n".join(quiz_lines)
        log_block = (
            f"{'=' * 70}\n"
            f"[{now}] [{severity}] QUISHING_SIMULATION\n"
            f"  Skenario      : {scenario_title}\n"
            f"  Aksi          : {user_action}\n"
            f"  URL           : {eval_result['url']}\n"
            f"  Skor URL      : {eval_result['total_score']}/{eval_result['max_score']} — "
            f"{eval_result['category']} ({eval_result['badge']})\n"
            f"  Skor Literasi : {user_score_str} — {user_level_str}\n"
            f"  Hasil quiz  : {accuracy_str}\n"
            f"  Detail quiz   :\n"
            f"{quiz_str}\n"
            f"  Parameter     :\n"
            f"{checks_str}\n"
            f"{'=' * 70}\n"
        )
    else:
        default_score = "0/100" if "A" in user_action else ("100/100" if "C" in user_action else "N/A")
        default_level = "CARELESS" if "A" in user_action else ("PROACTIVE" if "C" in user_action else "NOT_EVALUATED")
        log_block = (
            f"{'=' * 70}\n"
            f"[{now}] [{severity}] QUISHING_SIMULATION\n"
            f"  Skenario      : {scenario_title}\n"
            f"  Aksi          : {user_action}\n"
            f"  URL           : {eval_result['url']}\n"
            f"  Skor URL      : {eval_result['total_score']}/{eval_result['max_score']} — "
            f"{eval_result['category']} ({eval_result['badge']})\n"
            f"  Skor Literasi : {default_score} — {default_level}\n"
            f"  Parameter     :\n"
            f"{checks_str}\n"
            f"{'=' * 70}\n"
        )

    try:
        with open(log_path, mode="a", encoding="utf-8") as f:
            f.write(log_block)
        return True
    except IOError as e:
        print(f"{Colors.RED}[!] Gagal menulis ke file log Linux: {e}{Colors.RESET}")
        return False


def display_recent_logs(log_path: str = LOG_FILENAME, max_entries: int = 5) -> None:
    """
    riwayat file log Linux langsung ke terminal
    """
    print(f"\n{Colors.CYAN}{Colors.BOLD}=== [{log_path}] ==={Colors.RESET}")
    if not os.path.exists(log_path):
        print(f"{Colors.YELLOW}[i] Berkas log '{log_path}' belum memiliki riwayat rekaman.{Colors.RESET}")
        return

    try:
        with open(log_path, mode="r", encoding="utf-8") as f:
            content = f.read()

        if not content.strip():
            print(f"{Colors.YELLOW}[i] Berkas log kosong.{Colors.RESET}")
            return

        separator = "=" * 70
        entries = [e.strip("\n") for e in content.split(separator) if e.strip()]
        recent = entries[-max_entries:]
        print(f"{Colors.DIM}Menampilkan {len(recent)} log terakhir (Total: {len(entries)} entri):{Colors.RESET}\n")
        for entry in recent:
            lines = entry.strip().splitlines()
            for i, line in enumerate(lines):
                if i == 0 and ("CRITICAL" in line or "WARNING" in line or "INFO" in line):
                    if "CRITICAL" in line:
                        print(f"{Colors.RED}{line}{Colors.RESET}")
                    elif "WARNING" in line:
                        print(f"{Colors.YELLOW}{line}{Colors.RESET}")
                    else:
                        print(f"{Colors.GREEN}{line}{Colors.RESET}")
                else:
                    print(line)
            print(separator)
    except IOError as e:
        print(f"{Colors.RED}[!] Terjadi kesalahan saat membaca log: {e}{Colors.RESET}")


# ==============================================================================
# TAMPILAN ANTARMUKA TERMINAL (CLI DISPLAY)
# ==============================================================================
def print_banner():
    banner = f"""
{Colors.CYAN}{Colors.BOLD}======================================================================
     🛡️  QR CODE SAFETY ADVISOR - SIMULASI ANTI-QUISHING
                Platform Edukasi Keamanan Siber
======================================================================{Colors.RESET}
{Colors.DIM}Target Sistem  : Linux Terminal / Python CLI
Objek Studi    : Serangan Quishing (QR Code Phishing)
Prinsip Utama  : Zero Trust Architecture{Colors.RESET}
----------------------------------------------------------------------"""
    print(banner)


def print_evaluation_report(eval_result: dict):
    """
    status tingkat risiko, checklist rincian parameter yang terpenuhi,
    dan peringatan edukatif.
    """
    color = eval_result["color"]
    cat = eval_result["category"]
    badge = eval_result["badge"]
    score = eval_result["total_score"]
    
    print("\n" + "=" * 70)
    print(f"{Colors.BOLD}📊 HASIL ANALISIS KESELAMATAN URL TAUTAN QR CODE{Colors.RESET}")
    print("=" * 70)
    print(f"Target URL   : {Colors.UNDERLINE}{eval_result['url']}{Colors.RESET}")
    print(f"Total Skor   : {color}{Colors.BOLD}{score} / {eval_result['max_score']} Poin{Colors.RESET}")
    print(f"Tingkat Risiko: {color}{Colors.BOLD}{cat} - {badge}{Colors.RESET}")
    print("-" * 70)
    
    print(f"{Colors.BOLD}🔍 CHECKLIST RINCIAN PARAMETER EVALUASI:{Colors.RESET}")
    for idx, c in enumerate(eval_result["checks"], start=1):
        if c["is_violation"]:
            icon = f"{Colors.RED}[✗] TERLANGGAR{Colors.RESET}"
            pts = f"{Colors.RED}+{c['score_earned']} Pts{Colors.RESET}"
        else:
            icon = f"{Colors.GREEN}[✓] LOLOS    {Colors.RESET}"
            pts = f"{Colors.GREEN}+0 Pts  {Colors.RESET}"
            
        print(f"\n  {idx}. {c['name']} -> {icon} ({pts})")
        print(f"     {Colors.DIM}Detail: {c['detail']}{Colors.RESET}")

    print("\n" + "-" * 70)
    print(f"{Colors.BOLD}💡 PERINGATAN EDUKATIF & PANDUAN KEAMANAN SIBER:{Colors.RESET}")
    print(f"{color}{eval_result['guidance']}{Colors.RESET}")
    
    # Edukasi
    if eval_result["is_apk"]:
        print(f"\n{Colors.RED}{Colors.BOLD}⚠️  PERINGATAN KHUSUS MALWARE ANDROID (.APK):{Colors.RESET}")
        print(
            f"{Colors.YELLOW}   Jangan pernah mengaktifkan izin 'Install from Unknown Sources' "
            "\n   pada perangkat ponsel Anda untuk file dari tautan QR code fisik!\n"
            f"   Aplikasi .apk terkadang berisi trojan/spyware.{Colors.RESET}"
        )
    print("=" * 70)


def print_double_scoring_report(eval_result: dict, quiz_result: dict):
    """
    Mencetak laporan hasil quiz
    """
    url_color = eval_result["color"]
    user_color = quiz_result["level_color"]
    
    print("\n" + "=" * 70)
    print(f"{Colors.BOLD}{Colors.CYAN}📊 LAPORAN KOMPREHENSIF: SISTEM PENILAIAN GANDA (DOUBLE SCORING){Colors.RESET}")
    print("=" * 70)
    print(f"Target URL : {Colors.UNDERLINE}{eval_result['url']}{Colors.RESET}")
    print("-" * 70)
    
    # Ringkasan Skor
    print(f"{Colors.BOLD}🎯 [1] SKOR ANCAMAN URL ASLI (RISK THRESHOLD):{Colors.RESET}")
    print(f"   • Total Skor Bahaya   : {url_color}{Colors.BOLD}{eval_result['total_score']} / {eval_result['max_score']} Poin{Colors.RESET}")
    print(f"   • Klasifikasi Ancaman : {url_color}{Colors.BOLD}{eval_result['category']} ({eval_result['badge']}){Colors.RESET}")
    
    print(f"\n{Colors.BOLD}🧠 [2] SKOR LITERASI PENGGUNA (USER AWARENESS SCORE):{Colors.RESET}")
    print(f"   • Skor Literasi Anda  : {user_color}{Colors.BOLD}{quiz_result['awareness_score']} / {quiz_result['max_awareness_score']} Poin{Colors.RESET}")
    print(f"   • Predikat Kesadaran  : {user_color}{Colors.BOLD}{quiz_result['user_level']} - {quiz_result['level_badge']}{Colors.RESET}")
    print(f"   • Akurasi Analisis    : {Colors.BOLD}{quiz_result['correct_count']} dari {quiz_result['total_questions']} Soal Terjawab Benar{Colors.RESET}")
    print("-" * 70)

    # Perbandingan: Kenyataan vs Analisis Pengguna
    print(f"{Colors.BOLD}🔍 [3] PERBANDINGAN : KENYATAAN RISIKO URL vs HASIL ANALISIS ANDA:{Colors.RESET}\n")
    for q in quiz_result["questions"]:
        num = q["num"]
        param = q["parameter"]
        user_ans = q["user_answer"]
        key = q["correct_key"]
        fact = q["fact_text"]
        
        if q["is_correct"]:
            status_label = f"{Colors.GREEN}[✓] BENAR (+{q['score_earned']} Poin){Colors.RESET}"
        else:
            status_label = f"{Colors.RED}[✗] SALAH (+0 Poin){Colors.RESET}"
            
        print(f"  {Colors.BOLD}Soal #{num} - {param}:{Colors.RESET}")
        print(f"    • Jawaban Anda    : {Colors.CYAN}{user_ans}{Colors.RESET}")
        print(f"    • Kunci Fakta URL : {Colors.BOLD}{key}{Colors.RESET} ({fact})")
        print(f"    • Status Evaluasi : {status_label}")
        print()

    # Bagian Teguran Edukatif Khusus
    print("-" * 70)
    print(f"{Colors.BOLD}💡 [4] EVALUASI & TEGURAN EDUKATIF KHUSUS PENGGUNA:{Colors.RESET}")
    has_errors = any(not q["is_correct"] for q in quiz_result["questions"])
    
    if has_errors:
        print(f"{Colors.YELLOW}Perhatikan evaluasi perbaikan untuk parameter yang salah dianalisis:{Colors.RESET}\n")
        for q in quiz_result["questions"]:
            if not q["is_correct"] and q["reprimand"]:
                print(f"  {Colors.RED}{q['reprimand']}{Colors.RESET}\n")
    else:
        print(
            f"  {Colors.GREEN}{Colors.BOLD}🌟 LUAR BIASA! Seluruh analisis Anda tepat 100%.{Colors.RESET}\n"
            f"  {Colors.GREEN}Anda memiliki ketelitian tinggi dan literasi siber yang sangat tangguh\n"
            f"  dalam mendeteksi taktik Quishing serta penipuan berbasis kode QR.{Colors.RESET}\n"
        )

    # Panduan umum
    print("-" * 70)
    print(f"{Colors.BOLD}📌 PANDUAN TINDAKAN MITIGASI SIBER:{Colors.RESET}")
    print(f"{url_color}{eval_result['guidance']}{Colors.RESET}")
    
    if eval_result["is_apk"]:
        print(f"\n{Colors.RED}{Colors.BOLD}⚠️  PERINGATAN KHUSUS MALWARE ANDROID (.APK):{Colors.RESET}")
        print(
            f"{Colors.YELLOW}   Jangan pernah mengaktifkan izin 'Install from Unknown Sources'\n"
            f"   pada ponsel Anda untuk tautan QR! Berkas .apk tersebut berpotensi besar\n"
            f"   merupakan Remote Access Trojan (RAT) atau pencuri kode OTP SMS perbankan.{Colors.RESET}"
        )
    print("=" * 70)


def print_educational_guide():
    """Mencetak materi edukasi tentang Quishing"""
    guide = f"""
{Colors.CYAN}{Colors.BOLD}======================================================================
 📚 MODUL EDUKASI SIBER: MENGENAL BAHAYA QUISHING (QR CODE PHISHING)
======================================================================{Colors.RESET}

1. Apa itu Quishing?
   Quishing adalah gabungan dari 'QR Code' dan 'Phishing'. Pelaku kejahatan
   siber memanipulasi kode QR fisik atau digital untuk mengarahkan korban ke
   website palsu (credential harvesting) atau memicu unduhan malware otomatis.

2. Mengapa QR Code Berbahaya?
   - Human-Unreadable: Mata manusia tidak dapat membaca URL yang terkandung
     di dalam corak matriks QR Code tanpa pemindaian terlebih dahulu.
   - Physical Tampering: Pelaku mudah menempelkan stiker QR baru di atas QR
     resmi pada meja kafe, pom bensin, loket parkir, atau mading kampus.

3. Golden Rules Pencegahan Quishing bagi Mahasiswa:
   ✓ Selalu periksa preview URL sebelum menekan tombol 'Buka' atau 'Unduh'.
   ✓ Waspadai domain institusi tiruan (contoh : 'kampus.net').
   ✓ Waspadai protokol 'http://' pada halaman yang meminta data/login.
   ✓ TOLAK instalasi file .apk jika bukan berasal dari Google Play Store resmi.
   ✓ Segera laporkan stiker QR janggal kepada pengelola gedung atau Tim TI Kampus.
======================================================================"""
    print(guide)


def display_terminal_qr(url: str) -> None:
    """
    menampilkan gambar QR code
    """
    if qrcode is None:
        print(
            f"\n{Colors.YELLOW}[!] Library 'qrcode' belum terpasang di environment ini.\n"
            f"    Jalankan perintah berikut untuk menampilkan QR code: pip install qrcode{Colors.RESET}"
        )
        return

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=1,
        border=2,
    )
    qr.add_data(url)
    qr.make(fit=True)

    buf = io.StringIO()
    qr.print_ascii(out=buf, invert=True)
    qr_block = "\n".join(f"   {line}" for line in buf.getvalue().splitlines())

    print(f"\n{Colors.DIM}   [Gambar QR Code]{Colors.RESET}")
    try:
        print(qr_block)
    except UnicodeEncodeError:
        matrix = qr.get_matrix()
        for row in matrix:
            ascii_row = "".join("  " if cell else "##" for cell in row)
            print(f"   {ascii_row}")


# ==============================================================================
# ALUR
# ==============================================================================
def handle_scenario_interaction(scenario_data: dict):
    """
    1. Menampilkan narasi dan dummy URL
    2. Meminta input tindakan
    3. Jika B: Menjalankan Mini-Quiz 3 pertanyaan dan menghitung Skor Literasi
    4. Menyimpan bukti ke file log Linux
    """
    print("\n" + "=" * 70)
    print(f"{Colors.BOLD}{Colors.MAGENTA}📍 {scenario_data['title'].upper()}{Colors.RESET}")
    print("=" * 70)
    print(f"{Colors.BOLD}Lokasi Kejadian :{Colors.RESET} {scenario_data['location']}")
    print(f"{Colors.BOLD}Kategori Insiden:{Colors.RESET} {scenario_data['category_tag']}")
    print(f"{Colors.BOLD}Catatan Konteks :{Colors.RESET} {scenario_data['context_notes']}")
    print("\n" + "-" * 70)
    print(f"{Colors.BOLD}📝 Narasi Skenario:{Colors.RESET}")
    print(f"{scenario_data['narrative']}")
    print("-" * 70)
    print(f"{Colors.BOLD}🔗 Tautan Dummy URL Terbaca dari QR Code:{Colors.RESET}")
    print(f"   {Colors.CYAN}{Colors.UNDERLINE}{scenario_data['url']}{Colors.RESET}")
    display_terminal_qr(scenario_data["url"])
    print("-" * 70)

    # evaluasi URL & respons edukasi
    eval_result = evaluate_url_risk(scenario_data["url"])

    print(f"\n{Colors.BOLD}🎯 PILIHAN TINDAKAN ANDA SEBAGAI PENGGUNA:{Colors.RESET}")
    print(f"   [{Colors.RED}{Colors.BOLD}A{Colors.RESET}] Langsung unduh / buka tautan")
    print(f"   [{Colors.GREEN}{Colors.BOLD}B{Colors.RESET}] Periksa dulu (Mini-Quiz Analisis 3 Parameter Keamanan)")
    print(f"   [{Colors.BLUE}{Colors.BOLD}C{Colors.RESET}] Laporkan ke Unit Keamanan TI Kampus")

    while True:
        choice = input(f"\n{Colors.BOLD}Masukkan pilihan tindakan [A / B / C]: {Colors.RESET}").strip().upper()
        
        if choice == "A":
            action_desc = "A (Langsung Unduh)"
            print(f"\n{Colors.BG_RED}{Colors.WHITE}{Colors.BOLD} 💥 SIMULASI KONSEKUENSI FATAL (CYBER INCIDENT SIMULATION) {Colors.RESET}")
            if eval_result["category"] == "HIGH RISK":
                print(
                    f"{Colors.RED}{Colors.BOLD}🚨 PERANGKAT ANDA TERSERANG!{Colors.RESET}\n"
                    f"Anda langsung mengunduh dan mengeksekusi payload tanpa memeriksa.\n"
                    f"- File '{scenario_data['url'].split('/')[-1]}' terinstal sebagai trojan.\n"
                    f"- Kredensial login akun portal mahasiswa dan OTP SMS berhasil dicegat oleh penyerang!\n"
                    f"{Colors.YELLOW}>> Pelajaran Penting: Biasakan memilih opsi [B: Periksa Dulu] sebelum mengklik!{Colors.RESET}"
                )
            elif eval_result["category"] == "MEDIUM RISK":
                print(
                    f"{Colors.YELLOW}{Colors.BOLD}⚠️  PERINGATAN RISIKO TINGGI!{Colors.RESET}\n"
                    "Anda membuka tautan yang tidak terverifikasi. Informasi browsing Anda dapat disadap."
                )
            else:
                print(
                    f"{Colors.GREEN}{Colors.BOLD}ℹ️  KEBERUNTUNGAN ANDA BAIK!{Colors.RESET}\n"
                    "Tautan ini kebetulan merupakan promosi resmi kampus, namun mengunduh tanpa memeriksa\n"
                    "tetap merupakan kebiasaan berisiko tinggi (Bad Security Posture)!"
                )
            
            # bukti ke berkas log Linux
            write_audit_log(scenario_data["title"], action_desc, eval_result)
            print(f"\n{Colors.DIM}[✔] Insiden tercatat dalam berkas log Linux: '{LOG_FILENAME}'{Colors.RESET}")
            
            # kalau ingin melihat bedah parameter teknis
            sub = input(f"\nApakah Anda ingin melihat rincian evaluasi teknis URL ini? [y/N]: ").strip().lower()
            if sub == 'y':
                print_evaluation_report(eval_result)
            break

        elif choice == "B":
            action_desc = "B (Periksa Dulu - Mini-Quiz)"
            print(f"\n{Colors.GREEN}{Colors.BOLD}🛡️  MEMULAI EVALUASI INTERAKTIF & ANALISIS 3 PARAMETER KEAMANAN...{Colors.RESET}")
            
            # 1. Jalankan Mini-Quiz interaktif kepada pengguna
            quiz_result = run_interactive_quiz(scenario_data["url"], eval_result)
            
            # 2. Tampilkan laporan penilaian ganda (Double Scoring Report)
            print_double_scoring_report(eval_result, quiz_result)
            
            # 3. Tulis kedua skor ke berkas log Linux
            write_audit_log(scenario_data["title"], action_desc, eval_result, quiz_result=quiz_result)
            print(f"\n{Colors.DIM}[✔] Hasil simulasi & Skor Literasi tercatat di: '{LOG_FILENAME}'{Colors.RESET}")
            break

        elif choice == "C":
            action_desc = "C (Laporkan)"
            print(f"\n{Colors.BG_BLUE}{Colors.WHITE}{Colors.BOLD} 🛡️  TINDAKAN RESPONSIF: LAPORAN INSIDEN DITERIMA {Colors.RESET}")
            print(
                f"{Colors.CYAN}{Colors.BOLD}Terima kasih atas kewaspadaan Anda!{Colors.RESET}\n"
                "Anda menerapkan prinsip Zero Trust. Stiker/poster mencurigakan telah ditandai untuk\n"
                "dilepas oleh satpam kampus, dan domain telah dimasukkan ke daftar blokir (DNS Sinkhole)\n"
                "oleh Tim Cyber Security Kampus guna melindungi seluruh sivitas akademika."
            )
            
            # Tulis ke file log Linux
            write_audit_log(scenario_data["title"], action_desc, eval_result)
            print(f"\n{Colors.DIM}[✔] Laporan insiden diarsipkan dalam file log Linux: '{LOG_FILENAME}'{Colors.RESET}")
            
            # Tampilkan rincian URL
            print("\nBerikut adalah data verifikasi teknis yang dilampirkan ke berkas laporan Anda:")
            print_evaluation_report(eval_result)
            break

        else:
            print(f"{Colors.RED}[!] Pilihan '{choice}' tidak valid. Silakan pilih A, B, atau C.{Colors.RESET}")


def main_menu():
    """pengelola perulangan menu antarmuka CLI."""
    while True:
        print_banner()
        print(f"\n{Colors.BOLD}📋 MENU UTAMA SIMULASI & PEMBELAJARAN:{Colors.RESET}")
        print(f"  [{Colors.CYAN}1{Colors.RESET}] Skenario 1: {SCENARIOS['1']['title']}")
        print(f"  [{Colors.CYAN}2{Colors.RESET}] Skenario 2: {SCENARIOS['2']['title']}")
        print(f"  [{Colors.CYAN}3{Colors.RESET}] Skenario 3: {SCENARIOS['3']['title']}")
        print(f"  [{Colors.CYAN}4{Colors.RESET}] Lihat Berkas Log Linux")
        print(f"  [{Colors.CYAN}5{Colors.RESET}] Panduan & Tips Keamanan Quishing")
        print(f"  [{Colors.RED}0{Colors.RESET}] Keluar dari Program")
        
        choice = input(f"\n{Colors.BOLD}Pilih nomor menu [0-5]: {Colors.RESET}").strip()
        
        if choice in ["1", "2", "3"]:
            handle_scenario_interaction(SCENARIOS[choice])
        elif choice == "4":
            display_recent_logs()
        elif choice == "5":
            print_educational_guide()
        elif choice == "0":
            print(f"\n{Colors.GREEN}{Colors.BOLD}Terima kasih telah menggunakan QR Code Safety Advisor.{Colors.RESET}")
            print(f"{Colors.DIM}Tetap waspada, verifikasi sebelum memindai! Salam Cyber Security.{Colors.RESET}\n")
            sys.exit(0)
        else:
            print(f"\n{Colors.RED}[!] Pilihan '{choice}' tidak dikenali. Silakan masukkan angka 0 - 5.{Colors.RESET}")

        input(f"\n{Colors.DIM}Tekan [Enter] untuk kembali ke Menu Utama...{Colors.RESET}")
        # clear terminal
        if sys.platform != "win32":
            os.system("clear")
        else:
            os.system("cls")


# ==============================================================================
# TITIK MASUK PROGRAM
# ==============================================================================
if __name__ == "__main__":
    try:
        main_menu()
    except KeyboardInterrupt:
        print(f"\n\n{Colors.YELLOW}[!] Program dihentikan oleh pengguna (Ctrl+C). Keluar...{Colors.RESET}\n")
        sys.exit(0)
