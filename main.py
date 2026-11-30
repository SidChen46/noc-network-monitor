import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
import subprocess
import threading
import time
import re
import concurrent.futures
import yaml
import os
import sys
import shutil
import csv
import logging
from logging.handlers import TimedRotatingFileHandler
from datetime import datetime, timedelta
from collections import deque
import socket
import ipaddress
import openpyxl
from openpyxl.utils import get_column_letter
from openpyxl.styles import Font, PatternFill, Alignment

import matplotlib
matplotlib.use("TkAgg")
# 全域字型設定：優先使用微軟正黑體/芫荽，防止 Matplotlib 繪圖出現中文字型亂碼或豆腐塊 (□)
matplotlib.rcParams['font.sans-serif'] = ['Microsoft JhengHei', '芫荽', 'PingFang SC', 'SimHei', 'Segoe UI']
matplotlib.rcParams['axes.unicode_minus'] = False 

from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

def get_app_dir():
    """取得應用程式根目錄 (支援原本 Python 與 PyInstaller folder 模式)"""
    if getattr(sys, 'frozen', False):
        return os.path.abspath(os.path.dirname(sys.executable))
    if '__file__' in globals() and __file__:
        return os.path.abspath(os.path.dirname(__file__))
    return os.path.abspath(".")

def resource_path(relative_path):
    """取得資源路徑 (優選執行檔旁之檔案)"""
    app_dir = get_app_dir()
    local_path = os.path.join(app_dir, relative_path)
    if os.path.exists(local_path):
        return local_path
    try:
        base_path = sys._MEIPASS
        return os.path.join(base_path, relative_path)
    except Exception:
        return local_path

def apply_app_icon(window):
    """為視窗套用專屬圖示，確保工作列與視窗 100% 呈現企業 Icon"""
    try:
        import ctypes
        myappid = 'enterprise.noc.networkmonitor.2.0'
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(myappid)
    except Exception:
        pass
    ico_file = resource_path("app_icon.ico")
    if os.path.exists(ico_file):
        try:
            if isinstance(window, tk.Tk):
                window.iconbitmap(default=ico_file)
            else:
                window.iconbitmap(ico_file)
        except Exception:
            try:
                window.iconbitmap(ico_file)
            except Exception:
                pass

# ================= Windows 原生核心級 ICMP 發送引擎 (iphlpapi.dll) =================
import ctypes
from ctypes import wintypes
import struct

class _IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Ttl", ctypes.c_ubyte),
        ("Tos", ctypes.c_ubyte),
        ("Flags", ctypes.c_ubyte),
        ("OptionsSize", ctypes.c_ubyte),
        ("OptionsData", ctypes.c_void_p)
    ]

class _ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [
        ("Address", ctypes.c_ulong),
        ("Status", ctypes.c_ulong),
        ("RoundTripTime", ctypes.c_ulong),
        ("DataSize", ctypes.c_ushort),
        ("Reserved", ctypes.c_ushort),
        ("Data", ctypes.c_void_p),
        ("Options", _IP_OPTION_INFORMATION)
    ]

try:
    _iphlpapi = ctypes.windll.iphlpapi
    _IcmpCreateFile = _iphlpapi.IcmpCreateFile
    _IcmpCreateFile.restype = wintypes.HANDLE
    _IcmpCreateFile.argtypes = []

    _IcmpCloseHandle = _iphlpapi.IcmpCloseHandle
    _IcmpCloseHandle.restype = wintypes.BOOL
    _IcmpCloseHandle.argtypes = [wintypes.HANDLE]

    _IcmpSendEcho = _iphlpapi.IcmpSendEcho
    _IcmpSendEcho.restype = wintypes.DWORD
    _IcmpSendEcho.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.WORD,
        ctypes.POINTER(_IP_OPTION_INFORMATION),
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD
    ]
    _HAS_WIN_ICMP = True
except Exception:
    _HAS_WIN_ICMP = False

def native_win_icmp_ping(target, timeout_ms=800):
    """Windows Kernel-Level ICMP Ping Engine (iphlpapi.dll)
    - 0 行程開銷 (Zero Process Spawning Overhead)
    - 微秒核心級精確度 (Microsecond Kernel-Accurate Latency Measurement)
    - 徹底杜絕多線程行程併發擁塞造成的假高延遲與假掉包 (Zero False High-Latency / Packet Loss Spikes)
    """
    if not _HAS_WIN_ICMP:
        return None, "NO_WIN_ICMP"

    # 解析目標 IP (支援 IPv4 位址字串與網域名稱)
    try:
        if isinstance(target, str):
            target_str = target.strip()
        else:
            target_str = str(target).strip()

        try:
            ip_packed = socket.inet_aton(target_str)
        except OSError:
            resolved_ip = socket.gethostbyname(target_str)
            ip_packed = socket.inet_aton(resolved_ip)

        ip_addr = struct.unpack("<I", ip_packed)[0]
    except Exception as e:
        return None, f"INVALID_TARGET_{e}"

    hIcmp = _IcmpCreateFile()
    if hIcmp == wintypes.HANDLE(-1).value or hIcmp == 0 or hIcmp is None:
        return None, "HANDLE_ERROR"

    try:
        send_data = b"NOC_Network_Monitor_Ping_Packet!"
        reply_size = ctypes.sizeof(_ICMP_ECHO_REPLY) + len(send_data) + 32
        reply_buf = ctypes.create_string_buffer(reply_size)

        t_start = time.perf_counter()
        ret = _IcmpSendEcho(
            hIcmp,
            ip_addr,
            send_data,
            len(send_data),
            None,
            reply_buf,
            reply_size,
            int(timeout_ms)
        )
        t_elapsed_ms = (time.perf_counter() - t_start) * 1000.0

        if ret > 0:
            reply = ctypes.cast(reply_buf, ctypes.POINTER(_ICMP_ECHO_REPLY)).contents
            if reply.Status == 0:  # IP_SUCCESS
                rtt = int(reply.RoundTripTime)
                # 若核心回報 0 ms (<1ms 局域網/本機)，採用高精度計時校準 (保證回傳 >= 1 ms 避免 False Zero)
                if rtt == 0:
                    rtt = 1 if t_elapsed_ms < 1.0 else max(1, int(round(t_elapsed_ms)))
                return rtt, "PASS"
        return None, "TIMEOUT"
    except Exception as e:
        return None, f"EXC_{e}"
    finally:
        _IcmpCloseHandle(hIcmp)


def mask_ip_address_in_text(text):
    """資安資產隱蔽：將文字內所有 IPv4 位址徹底隱蔽，防止資安洩漏"""
    if not isinstance(text, str):
        return text
    ip_pattern = r'\b(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    return re.sub(ip_pattern, "[IP-PROTECTED]", text)

def sanitize_hostname(name_or_ip):
    """資安資產隱蔽：確保輸出至報告與信件之 Hostname 不會原樣暴露 IPv4 門牌位址"""
    if name_or_ip is None or str(name_or_ip).strip() == "":
        return "UNKNOWN-HOST"
    val = str(name_or_ip).strip()
    ip_pattern = r'^(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
    if re.match(ip_pattern, val):
        return f"NODE-HOST-{val.replace('.', '-')}"
    embedded_ip_pattern = r'\b(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    if re.search(embedded_ip_pattern, val):
        val = re.sub(embedded_ip_pattern, lambda m: f"NODE-HOST-{m.group(0).replace('.', '-')}", val)
    return val

def safe_yaml_dump(data, filepath):
    """安全寫入 YAML 檔案：採用 .tmp 原子寫入與 .bak 自動備份機制，防止斷電/異常造成檔案毀損"""
    tmp_file = filepath + ".tmp"
    bak_file = filepath + ".bak"
    try:
        if os.path.exists(filepath):
            try: shutil.copy2(filepath, bak_file)
            except: pass
        with open(tmp_file, 'w', encoding='utf-8') as f:
            yaml.dump(data, f, allow_unicode=True, default_flow_style=False)
            f.flush()
            try: os.fsync(f.fileno())
            except: pass
        os.replace(tmp_file, filepath)
    except Exception as e:
        logging.error(f"安全寫入 YAML 失敗 [{filepath}]: {e}")
        if os.path.exists(tmp_file):
            try: os.remove(tmp_file)
            except: pass

def detect_outlook_type():
    """
    自動偵測系統環境中安裝與運作之 Classic Outlook 客戶端 (Win32 COM / OUTLOOK.EXE)。
    """
    is_classic_running = False
    com_available = False

    # 1. 檢測 OUTLOOK.EXE 運行狀態
    try:
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        output = subprocess.check_output(["tasklist"], startupinfo=startupinfo, text=True, errors='replace').lower()
        if "outlook.exe" in output:
            is_classic_running = True
    except Exception:
        pass

    # 2. 檢測 Win32 COM 可用性
    try:
        try:
            import pythoncom
            pythoncom.CoInitialize()
        except Exception:
            pass
        import win32com.client
        outlook_app = win32com.client.Dispatch('Outlook.Application')
        if outlook_app is not None:
            com_available = True
    except Exception:
        com_available = False

    if is_classic_running or com_available:
        out_type = 'classic'
        display_name = 'Classic Outlook (Win32 COM)'
    else:
        out_type = 'fallback'
        display_name = '系統預設郵件客戶端 (SMTP/Mailto 備援)'

    return {
        'type': out_type,
        'display_name': display_name,
        'is_classic_running': is_classic_running,
        'is_new_running': False,
        'com_available': com_available,
        'ms_outlook_protocol': False,
        'mailto_protocol': True
    }

DEFAULT_EMAIL_TEMPLATES = {
    'alert_subject': "[告警通知] 網路節點 {name} 連線異常中斷",
    'alert_body': """系統偵測到以下網路節點持續回應異常，請相關維運人員撥空確認。

設備名稱 (Hostname): {name}
資產群組: {group}
樓層標籤: {floor}
發生時間: {time}
測試發送網卡: {nic_name}
系統負責人: {tester}

詳細診斷資訊 (包含 TraceRoute 與 DNS 解析結果) 請參閱本信件之 Log 附件。

==================================================
此信件由 企業級網路維運與自動化巡檢系統 自動發送。""",

    'recovery_subject': "[復原通知] 網路節點 {name} 已恢復正常連線",
    'recovery_body': """先前發生連線中斷之網路節點，目前已恢復正常連線狀態。

設備名稱 (Hostname): {name}
資產群組: {group}
樓層標籤: {floor}
回應延遲: {latency} ms
恢復時間: {time}
測試發送網卡: {nic_name}
系統負責人: {tester}

==================================================
此信件由 企業級網路維運與自動化巡檢系統 自動發送。""",

    'report_subject': "[巡檢報告] 網路全廠區巡檢數據報告 ({time})",
    'report_body': """網路全廠區巡檢作業已執行完畢，統計摘要如下：

測試負責人: {tester}
測試網卡: {nic_name}
執行時間: {time}

【全廠巡檢統計摘要】
--------------------------------------------------
* 巡檢目標總數: {total_count} 個
* PASS 測試成功數: {normal_count} 個
* 高延遲警告數: {warn_count} 個
* FAIL 測試失敗數: {offline_count} 個
--------------------------------------------------

逐項節點巡檢數據已導出並作為附件夾帶於此郵件中 (隱蔽 IP，僅保留 Hostname 資訊)。
請下載並開啟附件檔案查閱詳細數據與細節。

==================================================
此信件由 企業級網路維運與自動化巡檢系統 自動發送。"""
}

def center_window_on_parent(window, parent, width, height):
    """將子視窗 100% 置中對齊於父視窗正中央 (支援多螢幕多顯示器環境，自動適應筆電小螢幕)"""
    window.update_idletasks()
    try:
        if parent is None or not hasattr(parent, 'winfo_exists') or not parent.winfo_exists():
            screen_w = window.winfo_screenwidth()
            screen_h = window.winfo_screenheight()
            w = min(width, screen_w - 40)
            h = min(height, screen_h - 60)
            x = max(0, (screen_w - w) // 2)
            y = max(0, (screen_h - h) // 2)
            window.geometry(f"{w}x{h}+{x}+{y}")
            return

        parent.update_idletasks()
        parent_x = parent.winfo_rootx()
        parent_y = parent.winfo_rooty()
        parent_w = parent.winfo_width()
        parent_h = parent.winfo_height()
        
        if parent_w < 100 or parent_h < 100:
            parent_w = window.winfo_screenwidth()
            parent_h = window.winfo_screenheight()
            parent_x = 0
            parent_y = 0
            
        usable_w = min(width, max(360, parent_w - 20))
        usable_h = min(height, max(260, parent_h - 40))
        
        # 以父視窗座標計算正中央位置，確保於同一螢幕對齊
        x = parent_x + (parent_w - usable_w) // 2
        y = parent_y + (parent_h - usable_h) // 2
        
        window.geometry(f"{usable_w}x{usable_h}+{x}+{y}")
    except Exception:
        window.geometry(f"{width}x{height}")

class DarkMessageBox(tk.Toplevel):
    """專屬莫蘭迪暗黑風對話視窗 (替代標準 OS 亮白 messagebox)"""
    def __init__(self, parent, title, message, mode="info", buttons="ok"):
        super().__init__(parent)
        self.title(title)
        self.geometry("460x230")
        self.resizable(False, False)
        self.configure(bg="#0B0F19")
        self.transient(parent)
        self.grab_set()
        
        apply_app_icon(self)
        center_window_on_parent(self, parent, 460, 230)

        self.result = None

        header_colors = {
            "info": ("ℹ️  " + title, "#38BDF8"),
            "warning": ("⚠️  " + title, "#FBBF24"),
            "error": ("❌  " + title, "#F87171"),
            "success": ("✅  " + title, "#34D399"),
            "question": ("❓  " + title, "#A78BFA")
        }
        icon_title, accent_color = header_colors.get(mode, (title, "#38BDF8"))

        header_frame = tk.Frame(self, bg="#161E2E", pady=10)
        header_frame.pack(fill="x")
        tk.Label(header_frame, text=f" {icon_title} ", font=("芫荽", 13, "bold"), bg="#161E2E", fg=accent_color).pack()

        content_frame = tk.Frame(self, bg="#161E2E", padx=25, pady=15)
        content_frame.pack(fill="both", expand=True, padx=15, pady=10)

        tk.Label(content_frame, text=message, font=("芫荽", 11), bg="#161E2E", fg="#F3F4F6", justify="left", wraplength=400).pack(pady=(0, 15))

        btn_frame = tk.Frame(content_frame, bg="#161E2E")
        btn_frame.pack()

        if mode == "question" or buttons == "yesno":
            ttk.Button(btn_frame, text=" 確定 ", style="TestSub.TButton", command=self.on_yes).pack(side="left", padx=8)
            ttk.Button(btn_frame, text=" 取消 ", style="StopSub.TButton", command=self.on_no).pack(side="left", padx=8)
            self.bind("<Return>", lambda e: self.on_yes())
            self.bind("<Escape>", lambda e: self.on_no())
        else:
            ttk.Button(btn_frame, text=" 確定 ", style="TestSub.TButton", command=self.destroy).pack(side="left", padx=8)
            self.bind("<Return>", lambda e: self.destroy())
            self.bind("<Escape>", lambda e: self.destroy())

    def on_yes(self):
        self.result = True
        self.destroy()

    def on_no(self):
        self.result = False
        self.destroy()

class EditNodeDialog(tk.Toplevel):
    """修改監控節點對話視窗 (支援 Hostname, 群組, 樓層, 啟用狀態)"""
    def __init__(self, parent, old_ip, old_name, old_group, old_floor="1F", old_enabled=True, existing_groups=None, existing_floors=None):
        super().__init__(parent)
        self.title("修改監控節點資產")
        self.geometry("480x420")
        self.resizable(False, False)
        self.configure(bg="#0B0F19")
        self.transient(parent)
        self.grab_set()
        
        apply_app_icon(self)
        center_window_on_parent(self, parent, 480, 420)

        self.result = None
        if existing_groups is None:
            existing_groups = ["核心設備", "伺服器", "網路設備", "預設群組"]
        if existing_floors is None:
            existing_floors = ["1F", "2F", "3F", "4F", "5F", "B1", "B2", "機房", "未指定"]
            
        header_frame = tk.Frame(self, bg="#161E2E", pady=12)
        header_frame.pack(fill="x")
        tk.Label(header_frame, text=" ✏️ 修改設備節點資產資訊 ", font=("芫荽", 13, "bold"), bg="#161E2E", fg="#38BDF8").pack()
        
        form_frame = tk.Frame(self, bg="#161E2E", padx=25, pady=15)
        form_frame.pack(fill="both", expand=True, padx=15, pady=10)

        row_ip = tk.Frame(form_frame, bg="#161E2E")
        row_ip.pack(fill="x", pady=6)
        tk.Label(row_ip, text="節點實體 IP:", font=("芫荽", 11, "bold"), bg="#161E2E", fg="#9CA3AF", width=14, anchor="e").pack(side="left")
        self.ent_ip = tk.Entry(row_ip, font=("Consolas", 11), bg="#1F2937", fg="#38BDF8", relief="flat", insertbackground="white")
        self.ent_ip.pack(side="left", fill="x", expand=True, padx=(6, 0), ipady=3)
        self.ent_ip.insert(0, old_ip)

        row_name = tk.Frame(form_frame, bg="#161E2E")
        row_name.pack(fill="x", pady=6)
        tk.Label(row_name, text="設備名稱 (Hostname):", font=("芫荽", 11, "bold"), bg="#161E2E", fg="#F3F4F6", width=14, anchor="e").pack(side="left")
        self.ent_name = tk.Entry(row_name, font=("芫荽", 11), bg="#1F2937", fg="white", relief="flat", insertbackground="white")
        self.ent_name.pack(side="left", fill="x", expand=True, padx=(6, 0), ipady=3)
        self.ent_name.insert(0, old_name)

        row_group = tk.Frame(form_frame, bg="#161E2E")
        row_group.pack(fill="x", pady=6)
        tk.Label(row_group, text="資產群組 (Group):", font=("芫荽", 11, "bold"), bg="#161E2E", fg="#F3F4F6", width=14, anchor="e").pack(side="left")
        self.combo_group = ttk.Combobox(row_group, values=existing_groups, font=("芫荽", 11))
        self.combo_group.pack(side="left", fill="x", expand=True, padx=(6, 0))
        self.combo_group.set(old_group)

        row_floor = tk.Frame(form_frame, bg="#161E2E")
        row_floor.pack(fill="x", pady=6)
        tk.Label(row_floor, text="樓層標籤 (Floor):", font=("芫荽", 11, "bold"), bg="#161E2E", fg="#F3F4F6", width=14, anchor="e").pack(side="left")
        self.combo_floor = ttk.Combobox(row_floor, values=existing_floors, font=("芫荽", 11))
        self.combo_floor.pack(side="left", fill="x", expand=True, padx=(6, 0))
        self.combo_floor.set(old_floor if old_floor else "1F")

        row_enabled = tk.Frame(form_frame, bg="#161E2E")
        row_enabled.pack(fill="x", pady=6)
        tk.Label(row_enabled, text="監控啟用狀態:", font=("芫荽", 11, "bold"), bg="#161E2E", fg="#F3F4F6", width=14, anchor="e").pack(side="left")
        self.var_enabled = tk.BooleanVar(value=bool(old_enabled))
        self.chk_enabled = tk.Checkbutton(
            row_enabled,
            text="啟用此節點持續監控與巡檢",
            variable=self.var_enabled,
            font=("芫荽", 11),
            bg="#161E2E",
            fg="#34D399",
            selectcolor="#1F2937",
            activebackground="#161E2E",
            activeforeground="#34D399"
        )
        self.chk_enabled.pack(side="left", padx=(6, 0))

        btn_frame = tk.Frame(form_frame, bg="#161E2E")
        btn_frame.pack(pady=(12, 0))

        ttk.Button(btn_frame, text=" 💾 儲存修改 ", style="TestSub.TButton", command=self.on_save).pack(side="left", padx=8)
        ttk.Button(btn_frame, text=" 取消 ", style="StopSub.TButton", command=self.destroy).pack(side="left", padx=8)

        self.bind("<Return>", lambda e: self.on_save())
        self.bind("<Escape>", lambda e: self.destroy())
        self.ent_name.focus_set()

    def on_save(self):
        new_ip = self.ent_ip.get().strip()
        new_name = self.ent_name.get().strip()
        new_group = self.combo_group.get().strip()
        new_floor = self.combo_floor.get().strip()
        new_enabled = self.var_enabled.get()

        if not new_ip:
            DarkMessageBox(self, "輸入提示", "節點實體 IP 不能為空！", mode="warning")
            return
        if not new_name:
            DarkMessageBox(self, "輸入提示", "設備名稱不能為空！", mode="warning")
            return
        if not new_group:
            new_group = "預設群組"
        if not new_floor:
            new_floor = "未指定"

        self.result = {
            'ip': new_ip,
            'name': new_name,
            'group': new_group,
            'floor': new_floor,
            'enabled': new_enabled
        }
        self.destroy()

class CustomInputDialog(tk.Toplevel):
    """專屬暗黑風輸入對話框 (支援新增群組/樓層)"""
    def __init__(self, parent, title, prompt):
        super().__init__(parent)
        self.title(title)
        self.geometry("420x200")
        self.resizable(False, False)
        self.configure(bg="#0B0F19")
        self.transient(parent)
        self.grab_set()

        apply_app_icon(self)
        center_window_on_parent(self, parent, 420, 200)

        self.result = None

        header_frame = tk.Frame(self, bg="#161E2E", pady=10)
        header_frame.pack(fill="x")
        tk.Label(header_frame, text=f" ➕ {title} ", font=("芫荽", 13, "bold"), bg="#161E2E", fg="#38BDF8").pack()

        form_frame = tk.Frame(self, bg="#161E2E", padx=20, pady=15)
        form_frame.pack(fill="both", expand=True, padx=15, pady=10)

        tk.Label(form_frame, text=prompt, font=("芫荽", 11), bg="#161E2E", fg="#F3F4F6", anchor="w").pack(fill="x", pady=(0, 8))

        self.entry = tk.Entry(form_frame, font=("芫荽", 11), bg="#1F2937", fg="white", relief="flat", insertbackground="white")
        self.entry.pack(fill="x", ipady=4, pady=(0, 12))
        self.entry.focus_set()

        btn_frame = tk.Frame(form_frame, bg="#161E2E")
        btn_frame.pack()

        ttk.Button(btn_frame, text="確定", style="TestSub.TButton", command=self.on_ok).pack(side="left", padx=8)
        ttk.Button(btn_frame, text="取消", style="StopSub.TButton", command=self.destroy).pack(side="left", padx=8)

        self.bind("<Return>", lambda e: self.on_ok())
        self.bind("<Escape>", lambda e: self.destroy())

    def on_ok(self):
        val = self.entry.get().strip()
        self.result = val
        self.destroy()

class FullScanProgressWindow(tk.Toplevel):
    """全廠巡檢即時進度與狀態儀表視窗 (智能適應螢幕解析度與比例)"""
    def __init__(self, parent, app, enabled_ips):
        super().__init__(parent)
        self.app = app
        self.enabled_ips = enabled_ips
        self.total_count = len(enabled_ips)
        
        self.title("全廠網路單次巡檢即時進度儀表 (Full Scan Live Progress)")
        
        screen_w = self.winfo_screenwidth()
        screen_h = self.winfo_screenheight()
        target_w = min(880, max(600, int(screen_w * 0.75)))
        target_h = min(640, max(420, int(screen_h * 0.72)))
        
        self.geometry(f"{target_w}x{target_h}")
        self.minsize(580, 380)
        self.configure(bg="#0B0F19")
        self.transient(parent)
        self.grab_set()
        
        apply_app_icon(self)
        center_window_on_parent(self, parent, target_w, target_h)
            
        self.csv_path = None
        self.csv_rows = []
        self.pass_count = 0
        self.warn_count = 0
        self.fail_count = 0
        self.completed_count = 0
        
        # 1. 標題列
        top_bar = tk.Frame(self, bg="#161E2E", pady=8, padx=12)
        top_bar.pack(side="top", fill="x")
        tk.Label(top_bar, text=" 🚀 全廠區網路單次巡檢實時狀態 ", font=("芫荽", 13, "bold"), bg="#161E2E", fg="#38BDF8").pack(side="left")
        
        # 2. 卡片與進度條
        prog_frame = tk.Frame(self, bg="#161E2E", padx=12, pady=8)
        prog_frame.pack(side="top", fill="x", padx=12, pady=6)
        
        self.lbl_status = tk.Label(prog_frame, text="準備發動巡檢...", font=("芫荽", 11, "bold"), bg="#161E2E", fg="#F3F4F6")
        self.lbl_status.pack(anchor="w", pady=(0, 4))
        
        self.pbar = ttk.Progressbar(prog_frame, orient="horizontal", mode="determinate", style="NOC.Horizontal.TProgressbar")
        self.pbar.pack(fill="x", pady=5)
        self.pbar["maximum"] = self.total_count
        self.pbar["value"] = 0
        
        self.lbl_stats = tk.Label(prog_frame, text=f"巡檢目標總數: {self.total_count} | 完成: 0 | PASS: 0 | 警告: 0 | FAIL: 0", font=("Consolas", 10), bg="#161E2E", fg="#9CA3AF")
        self.lbl_stats.pack(anchor="w", pady=(5, 0))
        
        # 3. 底欄按鈕 (緊湊適應排版，防止按鈕被螢幕切除)
        btn_bar = tk.Frame(self, bg="#161E2E", pady=8, padx=12)
        btn_bar.pack(side="bottom", fill="x")
        
        self.btn_open_xlsx = ttk.Button(btn_bar, text="📊 Excel (.xlsx)", style="Action.TButton", state="disabled", command=self.open_xlsx)
        self.btn_open_xlsx.pack(side="left", padx=3)

        self.btn_open_csv = ttk.Button(btn_bar, text="📂 CSV (.csv)", style="Setting.TButton", state="disabled", command=self.open_csv)
        self.btn_open_csv.pack(side="left", padx=3)

        self.btn_open_log = ttk.Button(btn_bar, text="📄 LOG (.log)", style="Log.TButton", state="disabled", command=self.open_log)
        self.btn_open_log.pack(side="left", padx=3)
        
        self.btn_send_mail = ttk.Button(btn_bar, text="📧 寄送巡檢報告", style="TestSub.TButton", state="disabled", command=self.send_mail)
        self.btn_send_mail.pack(side="left", padx=3)
        
        ttk.Button(btn_bar, text="✖ 關閉", style="StopSub.TButton", command=self.destroy).pack(side="right", padx=3)

        # 4. 即時 Console 文字框
        console_frame = tk.Frame(self, bg="#161E2E", padx=10, pady=10)
        console_frame.pack(side="top", fill="both", expand=True, padx=15, pady=(0, 10))
        
        self.txt_log = tk.Text(console_frame, bg="#1F2937", fg="#F8FAFC", font=("Consolas", 10), borderwidth=0, wrap="word", insertbackground="white")
        c_scroll = ttk.Scrollbar(console_frame, command=self.txt_log.yview)
        self.txt_log.config(yscrollcommand=c_scroll.set)
        c_scroll.pack(side="right", fill="y")
        self.txt_log.pack(side="left", fill="both", expand=True)
        
        self.txt_log.tag_configure("pass", foreground="#34D399")
        self.txt_log.tag_configure("warn", foreground="#FBBF24")
        self.txt_log.tag_configure("fail", foreground="#F87171")
        self.txt_log.tag_configure("sys", foreground="#38BDF8")

        self.bind("<Escape>", lambda e: self.destroy())
        
        # 開始巡檢執行緒
        threading.Thread(target=self.run_full_scan, daemon=True).start()

    def append_console(self, msg, tag="sys"):
        def _update():
            try:
                if hasattr(self, 'txt_log') and self.txt_log.winfo_exists():
                    self.txt_log.insert(tk.END, msg + "\n", tag)
                    self.txt_log.see(tk.END)
            except Exception:
                pass
        try:
            if self.winfo_exists():
                self.after(0, _update)
        except Exception:
            pass

    def run_full_scan(self):
        self.append_console(f"=== 全廠區單次網路巡檢啟動 (目標數: {self.total_count}) ===", "sys")
        workers = self.app.get_dynamic_max_workers(len(self.enabled_ips))
        ping_c = self.app.app_settings.get('ping_count', 1)
        threshold = self.app.app_settings.get('tracert_threshold', 60)

        with self.app.lock: targets_copy = dict(self.app.targets)

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {executor.submit(self.app.get_latency_via_ping, ip, count=ping_c): ip for ip in self.enabled_ips}
            for future in concurrent.futures.as_completed(futures):
                ip = futures[future]
                lat = future.result()
                name = targets_copy.get(ip, {}).get('name', ip)
                group = targets_copy.get(ip, {}).get('group', '預設群組')
                floor = targets_copy.get(ip, {}).get('floor', '未指定')
                now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

                self.completed_count += 1

                # 若連線逾時，嘗試檢測是否為 AP 重開機取得新 DHCP IP
                roamed = False
                if lat is None and name and name != ip:
                    try:
                        import socket
                        resolved_ip = socket.gethostbyname(name.strip())
                        if resolved_ip and resolved_ip != ip:
                            new_lat = self.app.get_latency_via_ping(resolved_ip, count=1)
                            if new_lat is not None:
                                lat = new_lat
                                roamed = True
                                old_ip_record = ip
                                ip = resolved_ip
                                with self.app.lock:
                                    if old_ip_record in self.app.targets:
                                        t_meta = self.app.targets.pop(old_ip_record)
                                        self.app.targets[resolved_ip] = t_meta
                                        if old_ip_record in self.app.history:
                                            self.app.history[resolved_ip] = self.app.history.pop(old_ip_record)
                                        self.app.current_status[resolved_ip] = "PASS"
                                self.app.save_config()
                                self.app.root.after(0, self.app.update_tree_structure)
                                self.app.root.after(0, self.app.rebuild_tiles)
                    except Exception:
                        pass

                if lat is not None:
                    if lat > threshold:
                        self.warn_count += 1
                        tag = "warn"
                    else:
                        self.pass_count += 1
                        tag = "pass"
                    status_result = "PASS"
                    lat_str = f"{lat}"
                    if roamed:
                        log_line = f"[{now_str[11:]}] [{status_result}] Hostname: {name:<22} (原 {old_ip_record} 逾時，已自動偵測新 IP {ip} 成功連線！) | 群組: {group:<10} | 樓層: {floor:<6} | 延遲: {lat} ms"
                    else:
                        log_line = f"[{now_str[11:]}] [{status_result}] Hostname: {name:<22} ({ip:<15}) | 群組: {group:<10} | 樓層: {floor:<6} | 延遲: {lat} ms"
                else:
                    self.fail_count += 1
                    status_result = "FAIL"
                    lat_str = "Timeout"
                    tag = "fail"
                    log_line = f"[{now_str[11:]}] [{status_result}] Hostname: {name:<22} ({ip:<15}) | 群組: {group:<10} | 樓層: {floor:<6} | 測試結果: 連線逾時"

                self.csv_rows.append([sanitize_hostname(name), group, floor, status_result, lat_str, now_str])
                self.append_console(log_line, tag)

                # UI 進度更新 (含視窗存在防禦)
                def _update_ui(c=self.completed_count, cur_name=name, cur_ip=ip, p=self.pass_count, w=self.warn_count, f=self.fail_count):
                    try:
                        if hasattr(self, 'pbar') and self.pbar.winfo_exists():
                            self.pbar["value"] = c
                        if hasattr(self, 'lbl_status') and self.lbl_status.winfo_exists():
                            self.lbl_status.config(text=f"[{c}/{self.total_count}] 正在巡檢 Hostname: {cur_name} ({cur_ip} | {group} / {floor})...")
                        if hasattr(self, 'lbl_stats') and self.lbl_stats.winfo_exists():
                            self.lbl_stats.config(text=f"巡檢目標總數: {self.total_count} | 完成: {c} | PASS: {p} | 警告: {w} | FAIL: {f}")
                    except Exception:
                        pass
                try:
                    if self.winfo_exists():
                        self.after(0, _update_ui)
                except Exception:
                    pass

        # 生成正式 XLSX (最適欄寬), CSV 與 LOG 報告
        self.xlsx_path, self.csv_path, self.log_path = self.app.generate_single_test_report_files(self.csv_rows)

        def _finish():
            try:
                if hasattr(self, 'lbl_status') and self.lbl_status.winfo_exists():
                    self.lbl_status.config(text=f"✅ 全廠巡檢完成！報告已儲存 (Excel最適欄寬/CSV/LOG 共 {self.total_count} 個節點)")
                self.append_console("\n🎉 === 全廠巡檢完成！詳細數據已存至 Excel (最適欄寬) / CSV / LOG 報告 ===", "sys")
                if hasattr(self, 'btn_open_xlsx') and self.btn_open_xlsx.winfo_exists(): self.btn_open_xlsx.config(state="normal")
                if hasattr(self, 'btn_open_csv') and self.btn_open_csv.winfo_exists(): self.btn_open_csv.config(state="normal")
                if hasattr(self, 'btn_open_log') and self.btn_open_log.winfo_exists(): self.btn_open_log.config(state="normal")
                if hasattr(self, 'btn_send_mail') and self.btn_send_mail.winfo_exists(): self.btn_send_mail.config(state="normal")
                
                if hasattr(self.app, 'txt_audit_output') and self.app.txt_audit_output.winfo_exists():
                    out_txt = f"=== 巡檢報告測試結果 (共 {len(self.csv_rows)} 個節點, 報告中 IP 已隱蔽) ===\n"
                    for r in self.csv_rows:
                        out_txt += f"Hostname: {r[0]:<20} | 群組: {r[1]:<10} | 樓層: {r[2]:<6} | 測試結果: {r[3]:<16} | 延遲: {r[4]}ms\n"
                    self.app.txt_audit_output.delete("1.0", tk.END)
                    self.app.txt_audit_output.insert(tk.END, out_txt)
            except Exception:
                pass

        try:
            if self.winfo_exists():
                self.after(0, _finish)
        except Exception:
            pass

    def open_xlsx(self):
        if hasattr(self, 'xlsx_path') and self.xlsx_path and os.path.exists(self.xlsx_path):
            os.startfile(self.xlsx_path)
        else:
            messagebox.showwarning("警告", "Excel 報告檔案不存在！", parent=self)

    def open_csv(self):
        if self.csv_path and os.path.exists(self.csv_path):
            os.startfile(self.csv_path)
        else:
            messagebox.showwarning("警告", "CSV 報告檔案不存在！", parent=self)

    def open_log(self):
        if hasattr(self, 'log_path') and self.log_path and os.path.exists(self.log_path):
            os.startfile(self.log_path)
        else:
            messagebox.showwarning("警告", "LOG 報告檔案不存在！", parent=self)

    def send_mail(self):
        if not self.csv_rows: return
        tester = self.app.app_settings.get('tester_name', '未設定')
        nic_name = self.app.app_settings.get('selected_nic_name', '預設網卡')
        nic_mac = self.app.app_settings.get('selected_nic_mac', '未知')
        now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        context = {
            'tester': tester,
            'time': now_str,
            'total_count': self.total_count,
            'normal_count': self.pass_count,
            'warn_count': self.warn_count,
            'offline_count': self.fail_count,
            'nic_name': nic_name,
            'nic_mac': nic_mac
        }
        subject, body = self.app.render_email_content('report', context)
        report_recipient = self.app.app_settings.get('report_recipient', '').strip()
        self.app.dispatch_email(report_recipient, subject, body, self.csv_path, is_report=True)

class NodeIntegrityAuditWindow(tk.Toplevel):
    """節點資訊完整性與 DNS/IP 校驗中心 (核對清單與實際運行 IP 是否一致，支援 AP 動態 DHCP 漫遊一鍵同步)"""
    def __init__(self, parent, app):
        super().__init__(parent)
        self.app = app
        self.title("🔍 節點資訊完整性與 DNS/IP 校驗中心 (Node Integrity & IP Sync)")
        
        screen_w = self.winfo_screenwidth()
        screen_h = self.winfo_screenheight()
        target_w = min(1080, max(750, int(screen_w * 0.8)))
        target_h = min(680, max(460, int(screen_h * 0.75)))
        self.geometry(f"{target_w}x{target_h}")
        self.minsize(720, 420)
        self.configure(bg="#0B0F19")
        self.transient(parent)
        self.grab_set()
        
        apply_app_icon(self)
        center_window_on_parent(self, parent, target_w, target_h)
        
        self.audit_results = []
        self.is_auditing = False
        
        # 1. 頂部標題與說明
        top_bar = tk.Frame(self, bg="#161E2E", pady=10, padx=15)
        top_bar.pack(side="top", fill="x")
        tk.Label(top_bar, text=" 🔍 節點完整性與 IP 動態一致性校驗中心 ", font=("芫荽", 13, "bold"), bg="#161E2E", fg="#38BDF8").pack(side="left")
        tk.Label(top_bar, text=" (自動核對 Hostname 解析、DHCP 浮動 IP 與重複設備名稱) ", font=("芫荽", 10), bg="#161E2E", fg="#9CA3AF").pack(side="left", padx=5)
        
        # 2. 控制與按鈕列
        ctrl_bar = tk.Frame(self, bg="#161E2E", pady=8, padx=15)
        ctrl_bar.pack(side="top", fill="x", padx=12, pady=(6, 0))
        
        self.btn_start = ttk.Button(ctrl_bar, text="▶ 開始全面校驗", style="TestSub.TButton", command=self.start_audit)
        self.btn_start.pack(side="left", padx=4)
        
        self.btn_sync = ttk.Button(ctrl_bar, text="🔄 一鍵同步不一致 IP 至設定檔", style="Action.TButton", state="disabled", command=self.sync_mismatched_ips)
        self.btn_sync.pack(side="left", padx=4)

        self.btn_clean_dups = ttk.Button(ctrl_bar, text="🧹 清理重複名稱節點", style="Setting.TButton", state="disabled", command=self.clean_duplicate_hostnames)
        self.btn_clean_dups.pack(side="left", padx=4)
        
        ttk.Button(ctrl_bar, text="✖ 關閉", style="StopSub.TButton", command=self.destroy).pack(side="right", padx=4)
        
        # 進度條與狀態提示
        stat_bar = tk.Frame(self, bg="#161E2E", pady=6, padx=15)
        stat_bar.pack(side="top", fill="x", padx=12, pady=(0, 6))
        
        self.pbar = ttk.Progressbar(stat_bar, orient="horizontal", mode="determinate", style="NOC.Horizontal.TProgressbar")
        self.pbar.pack(fill="x", pady=2)
        
        self.lbl_summary = tk.Label(stat_bar, text="點擊【▶ 開始全面校驗】檢測全廠節點之 DNS 解析與 IP 一致性（雙擊表格任一列可直接編輯該節點）...", font=("芫荽", 10), bg="#161E2E", fg="#9CA3AF")
        self.lbl_summary.pack(anchor="w", pady=2)
        
        # 3. 核心結果表格
        table_frame = tk.Frame(self, bg="#161E2E", padx=10, pady=8)
        table_frame.pack(side="top", fill="both", expand=True, padx=12, pady=6)
        
        self.tree_audit = ttk.Treeview(table_frame, columns=("Name", "ConfigIP", "ResolvedIP", "Ping", "Status", "Action"), show="headings", style="NOC.Treeview")
        self.tree_audit.heading("Name", text="設備名稱 (Hostname)")
        self.tree_audit.heading("ConfigIP", text="設定檔 IP")
        self.tree_audit.heading("ResolvedIP", text="DNS/實際解析 IP")
        self.tree_audit.heading("Ping", text="新 IP 連通")
        self.tree_audit.heading("Status", text="校驗結果")
        self.tree_audit.heading("Action", text="處置建議")
        
        self.tree_audit.column("Name", width=190, anchor="w")
        self.tree_audit.column("ConfigIP", width=130, anchor="center")
        self.tree_audit.column("ResolvedIP", width=140, anchor="center")
        self.tree_audit.column("Ping", width=95, anchor="center")
        self.tree_audit.column("Status", width=140, anchor="center")
        self.tree_audit.column("Action", width=250, anchor="w")
        
        sb = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree_audit.yview)
        self.tree_audit.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.tree_audit.pack(side="left", fill="both", expand=True)
        
        self.tree_audit.tag_configure('match', background='#1F2937', foreground='#34D399')
        self.tree_audit.tag_configure('mismatch', background='#451A03', foreground='#FBBF24')
        self.tree_audit.tag_configure('dup', background='#4C1D24', foreground='#F87171')
        self.tree_audit.tag_configure('unresolved', background='#1E293B', foreground='#94A3B8')

        self.tree_audit.bind("<Double-1>", self.on_double_click_row)
        self.bind("<Escape>", lambda e: self.destroy())

        # 自動在開啟視窗後立即開始校驗
        self.after(200, self.start_audit)

    def start_audit(self):
        if self.is_auditing: return
        self.is_auditing = True
        self.btn_start.config(state="disabled")
        self.btn_sync.config(state="disabled")
        self.btn_clean_dups.config(state="disabled")
        
        for item in self.tree_audit.get_children():
            self.tree_audit.delete(item)
            
        with self.app.lock:
            targets_snapshot = dict(self.app.targets)
            
        total_targets = len(targets_snapshot)
        self.pbar["maximum"] = max(1, total_targets)
        self.pbar["value"] = 0
        self.lbl_summary.config(text=f"正在全面校驗 {total_targets} 個節點之 DNS 解析與 IP 一致性...")
        self.audit_results = []
        
        threading.Thread(target=self._run_audit_worker, args=(targets_snapshot,), daemon=True).start()

    def _run_audit_worker(self, targets_snapshot):
        import socket
        # 1. 先檢測重複 Hostname
        name_to_ips = {}
        for ip, meta in targets_snapshot.items():
            name = str(meta.get('name', ip)).strip()
            name_to_ips.setdefault(name, []).append(ip)

        dup_names = {name: ips for name, ips in name_to_ips.items() if len(ips) > 1 and name != ''}
        
        items_list = list(targets_snapshot.items())
        total = len(items_list)
        completed = 0
        matches = 0
        mismatches = 0
        dups = 0
        unresolved = 0
        
        workers = min(30, max(5, total // 4))
        
        def check_single(ip_entry):
            ip, meta = ip_entry
            name = str(meta.get('name', ip)).strip()
            is_dup = name in dup_names
            
            resolved_ip = None
            ping_lat = None
            
            # DNS/NetBIOS 解析
            if name and name != ip:
                try:
                    resolved_ip = socket.gethostbyname(name)
                except Exception:
                    # 嘗試純主機名稱
                    try:
                        clean_n = name.split('.')[0]
                        resolved_ip = socket.gethostbyname(clean_n)
                    except Exception:
                        pass
            
            if resolved_ip and resolved_ip != ip:
                # 測試新 IP 是否能連通
                ping_lat = self.app.get_latency_via_ping(resolved_ip, count=1)
                
            return {
                'ip': ip,
                'name': name,
                'meta': meta,
                'is_dup': is_dup,
                'dup_ips': dup_names.get(name, []),
                'resolved_ip': resolved_ip,
                'ping_lat': ping_lat
            }

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            future_to_entry = {executor.submit(check_single, item): item for item in items_list}
            for future in concurrent.futures.as_completed(future_to_entry):
                try:
                    res = future.result()
                except Exception:
                    res = {'ip': future_to_entry[future][0], 'name': '', 'is_dup': False, 'dup_ips': [], 'resolved_ip': None, 'ping_lat': None}
                
                completed += 1
                cfg_ip = res['ip']
                name = res['name']
                res_ip = res['resolved_ip']
                ping_lat = res['ping_lat']
                is_dup = res['is_dup']
                
                if is_dup:
                    dups += 1
                    status_text = "⚠️ 重複 Hostname"
                    ping_text = "-"
                    action_text = f"重複綁定 {len(res['dup_ips'])} 個 IP: {', '.join(res['dup_ips'])}"
                    tag = 'dup'
                elif res_ip:
                    if res_ip == cfg_ip:
                        matches += 1
                        status_text = "✅ IP 一致"
                        ping_text = "正常"
                        action_text = "設定與實際解析相符"
                        tag = 'match'
                    else:
                        mismatches += 1
                        status_text = "⚠️ IP 已變更 (DHCP)"
                        if ping_lat is not None:
                            ping_text = f"{ping_lat} ms"
                            action_text = f"新 IP 連線正常！建議同步更新為 {res_ip}"
                        else:
                            ping_text = "逾時"
                            action_text = f"解析為 {res_ip} 但 Ping 未通 (請查核)"
                        tag = 'mismatch'
                else:
                    unresolved += 1
                    status_text = "➖ 無法反解"
                    ping_text = "-"
                    action_text = "無 DNS/NetBIOS 紀錄，維持現有靜態 IP"
                    tag = 'unresolved'
                
                res_dict = {
                    'cfg_ip': cfg_ip,
                    'name': name,
                    'resolved_ip': res_ip or "無反解",
                    'ping_lat': ping_text,
                    'status': status_text,
                    'action': action_text,
                    'tag': tag,
                    'can_sync': (tag == 'mismatch' and ping_lat is not None and res_ip)
                }
                self.audit_results.append(res_dict)
                
                def _add_row(r=res_dict, c=completed):
                    try:
                        if hasattr(self, 'tree_audit') and self.tree_audit.winfo_exists():
                            self.tree_audit.insert("", "end", values=(r['name'], r['cfg_ip'], r['resolved_ip'], r['ping_lat'], r['status'], r['action']), tags=(r['tag'],))
                            self.pbar["value"] = c
                            self.lbl_summary.config(text=f"校驗進度: [{c}/{total}] 一致: {matches} | IP變更: {mismatches} | 重複: {dups} | 無法反解: {unresolved}")
                    except Exception:
                        pass
                        
                try:
                    if self.winfo_exists():
                        self.after(0, _add_row)
                except Exception:
                    pass

        def _finish_audit():
            try:
                self.is_auditing = False
                if hasattr(self, 'btn_start') and self.btn_start.winfo_exists(): self.btn_start.config(state="normal")
                sync_candidates = [r for r in self.audit_results if r.get('can_sync')]
                if sync_candidates and hasattr(self, 'btn_sync') and self.btn_sync.winfo_exists():
                    self.btn_sync.config(state="normal")
                if dups > 0 and hasattr(self, 'btn_clean_dups') and self.btn_clean_dups.winfo_exists():
                    self.btn_clean_dups.config(state="normal")
                    
                summary_msg = f"🎉 校驗完成！共檢驗 {total} 個節點 | ✅ 一致: {matches} | ⚠️ IP變更: {mismatches} | 🚨 重複名稱: {dups} | ➖ 無法反解: {unresolved}"
                if hasattr(self, 'lbl_summary') and self.lbl_summary.winfo_exists():
                    self.lbl_summary.config(text=summary_msg, fg="#38BDF8")
            except Exception:
                pass
                
        try:
            if self.winfo_exists():
                self.after(0, _finish_audit)
        except Exception:
            pass

    def sync_mismatched_ips(self):
        """將所有已確認連通之新 DHCP IP 一鍵同步更新至系統與 config.yaml"""
        sync_candidates = [r for r in self.audit_results if r.get('can_sync')]
        if not sync_candidates:
            messagebox.showinfo("提示", "目前沒有可同步的不一致 IP 節點。", parent=self)
            return
            
        confirm_msg = f"系統偵測到以下 {len(sync_candidates)} 個節點的實際 IP 與設定檔不一致 (已確認新 IP 可連通)：\n\n"
        for r in sync_candidates[:10]:
            confirm_msg += f" • {r['name']}: {r['cfg_ip']} ➔ {r['resolved_ip']}\n"
        if len(sync_candidates) > 10:
            confirm_msg += f" ... 另有 {len(sync_candidates) - 10} 個節點。\n"
        confirm_msg += "\n是否要立即更新上述節點的 IP 位址並同步存檔至 config.yaml？"
        
        if not messagebox.askyesno("確認同步 IP", confirm_msg, parent=self):
            return
            
        updated_count = 0
        with self.app.lock:
            for r in sync_candidates:
                old_ip = r['cfg_ip']
                new_ip = r['resolved_ip']
                if old_ip in self.app.targets and new_ip not in self.app.targets:
                    t_meta = self.app.targets.pop(old_ip)
                    self.app.targets[new_ip] = t_meta
                    if old_ip in self.app.history:
                        self.app.history[new_ip] = self.app.history.pop(old_ip)
                    old_stat = self.app.current_status.pop(old_ip, "PASS")
                    self.app.current_status[new_ip] = "PASS"
                    self.app.fail_counters.pop(old_ip, None)
                    self.app.alert_cooldowns.pop(old_ip, None)
                    self.app.alerted_nodes.discard(old_ip)
                    updated_count += 1
                    
        self.app.save_config()
        self.app.update_tree_structure()
        self.app.rebuild_tiles()
        self.app.rebuild_check_detail_terminals()
        
        messagebox.showinfo("同步成功", f"已成功將 {updated_count} 個節點更新為最新 DHCP IP 並完成存檔！", parent=self)
        self.start_audit()

    def clean_duplicate_hostnames(self):
        """清理重複名稱之無效或離線節點"""
        name_map = {}
        with self.app.lock:
            for ip, d in self.app.targets.items():
                name_map.setdefault(d.get('name', ip), []).append(ip)
                
        dups = {n: ips for n, ips in name_map.items() if len(ips) > 1}
        if not dups:
            messagebox.showinfo("提示", "目前沒有重複名稱之節點！", parent=self)
            return
            
        pruned_count = 0
        with self.app.lock:
            for name, ips in dups.items():
                # 保留第一個能 Ping 通的，或保留第一個
                alive_ip = None
                for ip in ips:
                    if self.app.get_latency_via_ping(ip, count=1) is not None:
                        alive_ip = ip
                        break
                keep_ip = alive_ip or ips[0]
                for ip in ips:
                    if ip != keep_ip and ip in self.app.targets:
                        del self.app.targets[ip]
                        self.app.history.pop(ip, None)
                        self.app.current_status.pop(ip, None)
                        pruned_count += 1
                        
        self.app.save_config()
        self.app.update_tree_structure()
        self.app.rebuild_tiles()
        self.app.rebuild_check_detail_terminals()
        messagebox.showinfo("清理完成", f"已清理 {pruned_count} 個重複/失效節點！", parent=self)
        self.start_audit()

    def on_double_click_row(self, event):
        sel = self.tree_audit.selection()
        if not sel: return
        item_vals = self.tree_audit.item(sel[0], "values")
        if item_vals:
            cfg_ip = item_vals[1]
            self.app.edit_selected_ip(target_ip=cfg_ip)

class HelpEncyclopediaWindow(tk.Toplevel):
    """專屬莫蘭迪暗黑風白話文百科與全模組手冊視窗"""
    def __init__(self, parent, initial_tab=0):
        super().__init__(parent)
        self.title("網路維運與自動化巡檢系統 - 白話文維運百科與全模組手冊")
        self.geometry("980x720")
        self.minsize(850, 600)
        self.configure(bg="#0B0F19")
        self.transient(parent)
        self.grab_set()
        
        apply_app_icon(self)

        center_window_on_parent(self, parent, 980, 720)
        
        self.font_h1 = ("芫荽", 14, "bold")
        self.font_h2 = ("芫荽", 12, "bold")
        self.font_body = ("芫荽", 11)
        self.font_code = ("Consolas", 10)
        
        top_bar = tk.Frame(self, bg="#161E2E", pady=10, padx=15)
        top_bar.pack(side="top", fill="x")
        tk.Label(top_bar, text=" 📖 白話文維運百科與全模組手冊 ", font=("芫荽", 14, "bold"), bg="#161E2E", fg="#38BDF8").pack(side="left")

        btn_bar = tk.Frame(self, bg="#161E2E", pady=10, padx=15)
        btn_bar.pack(side="bottom", fill="x")
        btn_close = ttk.Button(btn_bar, text="✖ 關閉說明視窗", style="StopSub.TButton", command=self.destroy)
        btn_close.pack(side="right")

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=15, pady=10)
        
        tab_concepts = ttk.Frame(notebook, style="NOC.TFrame")
        notebook.add(tab_concepts, text=" 白話概念小百科 ")
        self.build_concepts_tab(tab_concepts)
        
        tab_modules = ttk.Frame(notebook, style="NOC.TFrame")
        notebook.add(tab_modules, text=" 維運模組操作手冊 ")
        self.build_modules_tab(tab_modules)
        
        tab_troubleshoot = ttk.Frame(notebook, style="NOC.TFrame")
        notebook.add(tab_troubleshoot, text=" 常見網路問題與 S.O.P 排查 ")
        self.build_troubleshoot_tab(tab_troubleshoot)
        
        notebook.select(initial_tab)
        self.bind("<Escape>", lambda e: self.destroy())

    def _setup_text_tags(self, txt):
        txt.tag_configure("title", font=("芫荽", 15, "bold"), foreground="#38BDF8")
        txt.tag_configure("subtitle", font=("芫荽", 13, "bold"), foreground="#8B5CF6")
        txt.tag_configure("section", font=("芫荽", 12, "bold"), foreground="#34D399")
        txt.tag_configure("bold", font=("芫荽", 11, "bold"), foreground="#F59E0B")
        txt.tag_configure("code", font=("Consolas", 10), foreground="#A7F3D0", background="#111827")
        txt.tag_configure("highlight", font=("芫荽", 11, "bold"), foreground="#F472B6")
        txt.tag_configure("normal", font=("芫荽", 11), foreground="#F3F4F6")

    def _create_scrollable_text(self, parent):
        text_frame = tk.Frame(parent, bg="#161E2E")
        text_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        txt = tk.Text(text_frame, bg="#1F2937", fg="#F3F4F6", font=self.font_body, wrap="word", borderwidth=0, padx=15, pady=15, insertbackground="white")
        scrollbar = ttk.Scrollbar(text_frame, command=txt.yview)
        txt.config(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        txt.pack(side="left", fill="both", expand=True)
        self._setup_text_tags(txt)
        return txt

    def build_concepts_tab(self, parent):
        txt = self._create_scrollable_text(parent)
        
        content = [
            ("📖 零基礎白話文觀念百科 (核心技術小辭典)\n", "title"),
            ("="*60 + "\n\n", "subtitle"),
            
            ("1. IP 位址 vs. Hostname 設備名稱 —— 門牌與名牌\n", "subtitle"),
            ("• IP 位址 (IP Address): ", "bold"),
            ("例如 192.168.1.100，如同建築物的「實體數字門牌」。網路封包在底層傳輸時，全靠 IP 位址指引路徑。\n", "normal"),
            ("• Hostname 設備名稱: ", "bold"),
            ("例如 Core-SW-01 或 HR-Printer-02，如同貼在設備上的「文字名牌」。方便人員識別資產用途與維運管理。\n", "normal"),
            ("• 企業資安隱蔽保護 (IP Masking): ", "highlight"),
            ("根據 ISO 27001 與企業資安防護規範，輸出的報告與告警郵件若暴露真實內網 IP，容易造成拓撲洩漏。本系統產出之 CSV/XLSX 巡檢報告與 Email 告警皆自動啟用資安防護，將 IP 隱蔽為 [IP-PROTECTED] 或 NODE-HOST-192-168-1-100，既能維護資產可追溯性，又維護資安合規。\n\n", "normal"),
            
            ("2. Windows 原生核心級 ICMP 探針 (iphlpapi.dll) —— 零行程開銷與微秒精度\n", "subtitle"),
            ("• 核心技術: ", "bold"),
            ("系統直接調用 Windows 核心動態函式庫 iphlpapi.dll (IcmpCreateFile, IcmpSendEcho)，徹底捨棄傳統 Python 調用 ping.exe 行程的落後做法。\n", "normal"),
            ("• 核心優勢: ", "section"),
            ("零行程開銷 (Zero Process Overhead)、微秒級精準延遲度量，並徹底杜絕多執行緒行程並發擁塞時造成的假高延遲與假掉包。\n\n", "normal"),

            ("3. Ping 與 延遲 (Latency / ms 毫秒) —— 按門鈴與回應時間\n", "subtitle"),
            ("• Ping 探針機制: ", "bold"),
            ("發送 ICMP Echo Request 封包並等待 ICMP Echo Reply，就像向目標設備「按門鈴並確認是否有人應門」。\n", "normal"),
            ("• 延遲 (ms 毫秒): ", "bold"),
            ("從發出探針到收到回應的來回時間 (Round-Trip Time, RTT)。1 秒 = 1,000 毫秒 (ms)。\n", "normal"),
            ("  - 🟢 < 10 ms: ", "section"), ("連線極佳 (區域網路 LAN 內網傳輸速度)\n", "normal"),
            ("  - 🟢 10 ~ 50 ms: ", "section"), ("連線良好 (跨廠區專線 / VPN 遠距連線)\n", "normal"),
            ("  - 🟡 50 ~ 150 ms: ", "section"), ("高延遲警告 (網路擁塞 / 佇列積壓)\n", "normal"),
            ("  - 🔴 > 150 ms / Timeout: ", "section"), ("異常 / 中斷 (斷線、封包遺失或防火牆阻擋)\n", "normal"),
            ("• 多採樣統計: ", "bold"),
            ("系統支援自訂每個目標測試 Ping 次數 (如 1~10 次)，自動計算最小、最大與平均延遲，排除單次網路抖動干擾。\n\n", "normal"),

            ("4. 高併發執行緒數 (Workers Concurrency) —— 多巡檢員並行\n", "subtitle"),
            ("• 傳統單執行緒 (Serial): ", "bold"),
            ("若 sequential 逐一 Ping 100 台設備，每台等待 1 秒，總共需要 100 秒才能完成一輪巡檢。\n", "normal"),
            ("• 高併發 Workers (Parallel): ", "bold"),
            ("系統採用 ThreadPoolExecutor 多線程併發架構，相當於同時派 50 位巡檢員並行按門鈴，僅需 2~3 秒即可完成全廠數百台設備健康體檢。\n", "normal"),
            ("• 動態擴縮演算法 (Dynamic Scaling): ", "highlight"),
            ("系統依據目前啟用的監控節點總數動態計算最佳 Workers 數量：min(configured_max_workers, max(10, total_nodes // 5))，硬體安全上限為 50，兼顧秒級掃描效能與 CPU/網卡負載平衡。\n\n", "normal"),

            ("5. 網段掃描與 Subnet 子網路遮罩 —— 區域範圍搜尋\n", "subtitle"),
            ("• 子網路遮罩 (Subnet Mask): ", "bold"),
            ("用於劃分區域網路的 IP 範圍。網段自動掃描模組支援三種靈活語法：\n", "normal"),
            ("  - CIDR 標記法: ", "section"), ("如 192.168.1.0/24 (自動計算並掃描 .1 ~ .254 共 254 個 IP)\n", "code"),
            ("  - IP 範圍 notation: ", "section"), ("如 10.0.0.1-10.0.0.50 (指定連續起訖 IP 範圍)\n", "code"),
            ("  - 逗號分隔清單: ", "section"), ("如 192.168.1.1, 192.168.1.5, 192.168.1.10 (指定特定 IP 組合)\n", "code"),
            ("• 32-bit 數學整數排序: ", "bold"),
            ("探索清單支援點擊 IP 標題進行數學整數遞增/遞減排序，非傳統 ASCII 字串錯位排版。\n\n", "normal"),

            ("6. 預約排程與循環週期 —— 定時自動化巡檢助手\n", "subtitle"),
            ("• 排程巡檢概念: ", "bold"),
            ("允許網管人員設定背景自動巡檢任務，時間一到自動執行巡檢、生成戰情報告並發送 Email。\n", "normal"),
            ("• 四種循環週期 (Recurrence Cycles):\n", "bold"),
            ("  - 單次執行 (Once): 於指定日期時間點執行一次後自動標記完成。\n", "normal"),
            ("  - 每日 (Daily): 每天於指定多個時間點 (如 09:00, 10:00, 13:00) 準時發動每日例行巡檢。\n", "normal"),
            ("  - 每週 (Weekly): 每週指定日期與時間點發動週報巡檢。\n", "normal"),
            ("  - 每月 (Monthly): 每月指定日期與時間點發動月報巡檢。\n", "normal"),
            ("• 背景無感掃描: ", "highlight"),
            ("背景獨立 Scheduler 每 10 秒自動檢查觸發時間點，全過程零卡頓、不影響主畫面操作。\n\n", "normal"),

            ("7. Classic Outlook Win32 COM 郵件與簽名檔完整保留 —— 企業郵件整合\n", "subtitle"),
            ("• 企業環境需求: ", "bold"),
            ("企業內部網路常封鎖外網 SMTP 埠，要求郵件必須經由企業 Outlook 客戶端發送。\n", "normal"),
            ("• Win32 COM 自動化技術: ", "bold"),
            ("系統能自動感應背景執行的 Classic Outlook (OUTLOOK.EXE) 並透過 Win32 COM (Outlook.Application) 驅動發信。\n", "normal"),
            ("• 完整保留 HTML 企業簽名檔: ", "highlight"),
            ("不同於傳統 Python 純文字郵件，COM 驅動發信能完整保留使用者在 Outlook 內設定的 HTML 簽名檔、企業 Logo 圖片、格式字型與預設寄件帳號，發信零警告跳窗。\n", "normal"),
            ("• 雙軌備援機制 (Fallback Engine): ", "bold"),
            ("若環境未安裝 Classic Outlook，系統會自動流暢降級切換至系統預設 Mailto 協定，確保告警 100% 傳送。\n\n", "normal"),

            ("8. 原子寫入 (Atomic Safe-Write) 與自癒修復機制\n", "subtitle"),
            ("• 安全寫入原理: ", "bold"),
            ("系統更新 config.yaml、app_settings.yaml 與 scheduled_tasks.yaml 時，一律先寫入 .tmp 暫存檔並同步 flush/fsync 至硬碟，最後透過原子操作替換正式檔案，並同步留存 .bak 備份。\n", "normal"),
            ("• 突發斷電自癒: ", "highlight"),
            ("遭遇突發斷電或系統異常重啟時，系統能自動從 .bak 檔無損自癒還原，防止設定檔毀損為 0 位元組。\n\n", "normal")
        ]
        
        for item in content:
            txt.insert(tk.END, item[0], item[1])
        txt.config(state="disabled")

    def build_modules_tab(self, parent):
        txt = self._create_scrollable_text(parent)
        
        content = [
            ("🛠️ Enterprise NOC 9 大維運模組完整操作手冊 (全功能原始碼核定版)\n", "title"),
            ("="*60 + "\n\n", "subtitle"),

            ("【頂部全域控制列與緊急告警跑馬燈】\n", "subtitle"),
            ("• 長時持續背景監控: ", "bold"),
            ("包含按鈕「啟動持續監控」與「暫停持續監控」，中央附帶即時狀態徽章 (例如「狀態: 監控中 (間隔 5 秒)」或「狀態: 已就緒 (點擊啟動)」)。\n", "normal"),
            ("• 單次獨立巡檢與報告: ", "bold"),
            ("包含按鈕「執行全廠巡檢」(喚起即時進度儀表視窗) 與「寄送巡檢報告」。\n", "normal"),
            ("• 頂部紅色緊急告警橫幅 (Red Alert Banner): ", "highlight"),
            ("當有節點連線中斷時自動彈出「🚨 警告：目前共有 X 個網路節點連線中斷！」，並提供「🔥 僅顯示斷線節點」按鈕(點擊後切換為「🌐 顯示所有節點」)，一鍵過濾全場正常節點。\n\n", "normal"),

            ("1. 監控儀表板 (Dashboard) —— 全廠連線戰情指揮中心\n", "subtitle"),
            ("• 模組簡介: ", "bold"),
            ("整合全廠 4 大連線指標卡片、運維文字摘要看板與甜甜圈比例圖表。\n", "normal"),
            ("• 4 大統計卡片: ", "section"),
            ("監控中節點 (深藍)、PASS (正常在線) (翡翠綠)、高延遲警告 (琥珀金)、FAIL (斷線離線) (玫瑰紅)。\n", "normal"),
            ("• 系統維運運作摘要: ", "bold"),
            ("即時呈現持續運作時間、系統健康度指數 (百分比)、累計測試封包成功/失敗數、防假告警攔截瞬斷次數、目前輪詢參數與測試網卡 MAC。\n", "normal"),
            ("• 設備健康度比例 (Doughnut Chart): ", "bold"),
            ("採用 Matplotlib 環形甜甜圈圖，即時標記 PASS、高延遲與 FAIL 的精準佔比。\n\n", "normal"),

            ("2. 服務連線狀態 (Service Status) 與 異常節點速查區\n", "subtitle"),
            ("• 模組簡介: ", "bold"),
            ("提供「圖形卡片 (Tiles)」與「高效表格 (Treeview)」雙檢視，並整合異常主機專用速查表。\n", "normal"),
            ("• 頂部過濾工具列:\n", "bold"),
            ("  - 關鍵字搜尋 (名稱/群組/樓層): 隨打隨過濾節點。\n", "normal"),
            ("  - 方塊欄數: 可選「一列 4 格 (超寬)」、「一列 6 格 (寬檔)」、「一列 8 格 (標準)」、「一列 12 格 (精簡)」。\n", "normal"),
            ("  - 檢視模式: 可選「自動偵測 (Auto)」(節點超過100台自動切換表格)、「圖形卡片 (Tiles)」、「高效表格 (Treeview)」。\n", "normal"),
            ("  - 清除搜尋與過濾: 一鍵還原所有預設視圖。\n", "normal"),
            ("• 互動操作: ", "section"),
            ("單擊卡片可切換選中節點並即時繪製下方延遲歷史波形；雙擊卡片或表格列直接彈出「修改監控節點資產」視窗！\n", "normal"),
            ("• 🚨 異常節點速查區 (Real IP Fault Audit Table): ", "highlight"),
            ("位於下方，專供網管即時定位 FAIL / WARN 節點，附帶按鈕「🔓 顯示/隱藏實體 IP (NOC Admin)」；雙擊速查區任一列可秒級跳轉「單點診斷」並自動啟動深度體檢！\n\n", "normal"),

            ("3. 預約排程巡檢 (Scheduled Tasks) —— 自動化定時巡檢與報告\n", "subtitle"),
            ("• 模組簡介: ", "bold"),
            ("設定背景自動定時巡檢任務，無須人工守候，時間一到背景自動完成巡檢、儲存報告與發送郵件。\n", "normal"),
            ("• ➕ 新增預約排程任務表單:\n", "bold"),
            ("  - 1. 指定測試日期: 支援手動輸入 YYYY-MM-DD，或點選快捷鍵「今天」、「明天」、「+2天」、「+7天」。\n", "normal"),
            ("  - 循環週期 (Cycle): 支援「單次執行 (Once)」、「每日 (Daily)」、「每週 (Weekly)」、「每月 (Monthly)」。\n", "normal"),
            ("  - 2. 預約時間點: 逗號隔開時段，支援快捷鍵「工作日時段」與「雙數點整點」。\n", "normal"),
            ("  - 3. 測試目標 IP: 支援快捷鍵「帶入所有啟用節點」與「帶入 PASS 在線節點」。\n", "normal"),
            ("  - 點擊按鈕「 ➕ 建立排程任務 」即可登記任務。\n", "normal"),
            ("• 排程清單管理工具列: ", "section"),
            ("「🗑️ 刪除選取排程」、「⚡ 立即手動測試所選任務」、「🔄 啟用/停用切換」、「🧹 清除已完成排程」。\n", "normal"),
            ("• 📟 排程背景自動觸發即時日誌: 底層 Live Console 即時輸出背景 Scheduler 觸發歷程。\n\n", "normal"),

            ("4. 網段自動掃描 (Subnet Discovery) —— 未知資產與大網段自動搜尋\n", "subtitle"),
            ("• 模組簡介: ", "bold"),
            ("掃描 C 類子網段或指定 IP 範圍，尋找線上活躍主機並支援一鍵批次匯入系統庫。\n", "normal"),
            ("• 掃描範圍 3 種支援語法:\n", "bold"),
            ("  - CIDR 格式: 192.168.1.0/24 (自動展開 .1 ~ .254 全網段)\n", "code"),
            ("  - 連續起訖區間: 10.0.0.1-10.0.0.50 或 192.168.1.1-30\n", "code"),
            ("  - 離散清單: 192.168.1.1, 192.168.1.5, 192.168.1.10\n", "code"),
            ("• 操作 SOP: ", "section"),
            ("點擊按鈕「掃描網段」啟動並發探針，進度條即時更新；在下方表格勾選目標後，點擊按鈕「勾選加入監控」，系統自動以「探索設備_[IP]」與「探索資產」群組寫入監控庫。\n", "normal"),
            ("• 排序功能: ", "highlight"),
            ("點擊表格標題欄「選擇」、「探索到的 IP 位址」(32-bit 整數排序)、「回應延遲」、「測試結果」可自由切換 ▲/▼ 升降冪排序。\n\n", "normal"),

            ("5. 單點診斷與萬用排查 (Deep Diagnostics) —— 深度網路故障診斷工具箱\n", "subtitle"),
            ("• 模組簡介: ", "bold"),
            ("針對特定疑難雜症設備，提供 ICMP 深度探針、8 大常規 Port 連通檢測、DNS 雙向解析與 TraceRoute 路由追蹤。\n", "normal"),
            ("• 操作控制鍵:\n", "bold"),
            ("  - 輸入「排查目標 IP / 網域名稱」(預設 8.8.8.8)。\n", "normal"),
            ("  - 點擊「開始深度體檢」: 左側面板輸出 10 次 ICMP 延遲 (接收率, Min, Max, Avg, Jitter 抖動值) 以及 8 大常見連接埠 (80, 443, 22, 3389, 53, 445, 8080, 3306) 開啟狀態；右側面板輸出 DNS PTR 反解與 15 Hop TraceRoute 路由地圖。\n", "normal"),
            ("  - 命令行快捷按鈕:「Ping」(4次)、「TraceRoute」(15跳)、「NSLookup」(網域解析)、「IPConfig」(網卡全配置)、「清除終端」(清空主控台)。\n\n", "normal"),

            ("6. 巡檢報告與歷史 Log (Audit & Logs) —— 雙軌日誌與自動化報告管理\n", "subtitle"),
            ("• 模組簡介: ", "bold"),
            ("整合全廠單次巡檢戰情報告、Excel 最適欄寬輸出與歷史雙軌日誌。\n", "normal"),
            ("• 上半部操作 (單次巡檢與報告生成):\n", "bold"),
            ("  - 點擊「執行全廠巡檢 (進度儀表視窗)」: 啟動單次全廠掃描進度視窗。\n", "normal"),
            ("  - 點擊「匯出 CSV 戰情報告 (僅留 Hostname)」: 支援儲存為 .xlsx (自動套用標題樣式與 openpyxl 自動最適欄寬，告別欄位擠壓)、.csv 或 .log 檔。\n", "normal"),
            ("  - 點擊「寄送巡檢報告信件」: 自動呼叫 Outlook/SMTP 發送報告。\n", "normal"),
            ("• 下半部操作 (歷史 Log 檢視中心):\n", "bold"),
            ("  - 左側清單分流「每日長時監控日誌」(MonitorLog) 與「巡檢報告與斷線紀錄 (CSV/Log)」(SingleTest/Alert)，點擊「手動掃描紀錄檔案」可重新整理。\n", "normal"),
            ("  - 右側工具列支援「關鍵字搜尋」、按鈕「用 Excel / 記事本開啟」、「清空檔案」與「重新載入」。\n\n", "normal"),

            ("7. 即時動態牆 (Live Terminal Wall) —— 高階 NOC 多終端矩陣\n", "subtitle"),
            ("• 模組簡介: ", "bold"),
            ("為每一個啟用中的監控節點生成專屬的迷你終端視窗 (3 欄式自動網格排版)。\n", "normal"),
            ("• 視窗內容: ", "bold"),
            ("外框清楚標記「[資產群組 / 樓層標籤] Hostname: 設備名稱」，視窗內獨立滾動呈現該設備之連線回報、防假告警抑制歷程與復原事件。\n", "normal"),
            ("• 防爆量保護: ", "highlight"),
            ("各獨立迷你終端均維持最新 15 行日誌並自動平滑滾動，零記憶體外洩與畫面卡頓。\n\n", "normal"),

            ("8. 節點與資產管理 (Asset & Group Management) —— 雙子頁籤集中維護\n", "subtitle"),
            ("• 模組架構: 包含「監控設備節點管理 (Hostname & Floor)」與「資產群組與劃分管理」雙子頁籤。\n", "bold"),
            ("• 子頁籤 1 (節點管理操作):\n", "normal"),
            ("  - ＋ 新增監控設備資產: 輸入 IP 位址、設備名稱 (Hostname)、選擇資產群組、選擇樓層標籤後點擊「＋ 新增設備」。\n", "normal"),
            ("  - 控制列按鈕:「修改選取」、「刪除選取」、「批次開關」、「全部啟用」、「全部停用」、「匯入 TXT/YAML」、「匯出 YAML」與「輪詢頻率」(5秒/10秒/30秒/60秒)。\n", "normal"),
            ("  - 全自動連動機制: 匯入文字檔時若包含新群組或新樓層，系統會自動在全域下拉選單同步建立，無需手動配置！\n", "highlight"),
            ("• 子頁籤 2 (群組與劃分管理操作):\n", "normal"),
            ("  - 建立群組: 輸入全新群組名稱後點擊「 ➕ 建立群組 」。\n", "normal"),
            ("  - 群組維護: 選取群組點擊「✏️ 批次修改群組名稱」(轄下設備自動同步更新)、「🗑️ 刪除群組」或「🔄 重新整理」。\n\n", "normal"),

            ("9. 平台與郵件範本設定 (Platform & Mail Settings) —— 核心參數與郵件樣板\n", "subtitle"),
            ("• 模組簡介: ", "bold"),
            ("自適應滾動面板 (小螢幕與筆電 100% 可視)，管理網卡綁定、收件名單、防假告警閾值與郵件範本。\n", "normal"),
            ("• 網卡與平台參數區:\n", "bold"),
            ("  - 「選擇測試網卡」下拉選單與按鈕「重新整理網卡」。\n", "normal"),
            ("  - 人員與郵件名單: 系統負責人員、巡檢報告主收件者、巡檢報告 CC 副本、斷線告警主收件者、斷線告警 CC 副本、預設/通用 CC 副本。\n", "normal"),
            ("  - 數值參數: 單節點 Ping 次數 (次)、同時併發 Ping 執行緒數 (Workers)、高延遲警告門檻 (ms)、連續失敗容錯 (次)、告警冷卻時間 (分)。\n", "normal"),
            ("  - ⚡ 200+ 大規模極速模式: 勾選後輪詢超時精簡為 600ms，數百站點秒殺完成！\n", "highlight"),
            ("  - 郵件狀態: 顯示偵測到的郵件客戶端 (如 Classic Outlook Win32 COM) 並附帶按鈕「🔄 重新偵測郵件環境」。\n", "normal"),
            ("• ✉️ Email 通知與警報信件範本管理:\n", "bold"),
            ("  - 3 大範本分頁:「🚨 斷線緊急警報範本」、「✅ 設備連線復原範本」、「📊 巡檢與日報範本」，均支援編輯主旨與內文。\n", "normal"),
            ("  - 支援動態變數: {name}=設備名, {group}=群組, {floor}=樓層, {latency}=延遲ms, {time}=時間, {tester}=人員, {nic_name}=網卡名, {nic_mac}=MAC。\n", "section"),
            ("  - 底部控制鍵:「💾 儲存全站設定」、「📦 匯出備份」、「📥 匯入還原」、「🔄 預設範本」。\n\n", "normal"),

            ("10. 全廠巡檢即時進度儀表 (FullScanProgressWindow)\n", "subtitle"),
            ("• 模組簡介: ", "bold"),
            ("點擊「執行全廠巡檢」彈出之專屬實時視窗。\n", "normal"),
            ("• 儀表內容: ", "bold"),
            ("頂部實時進度條與統計文字 (總數, 完成, PASS, 警告, FAIL)，中央 Console 逐行顯示測試日誌。\n", "normal"),
            ("• 掃描完成解鎖按鈕: ", "highlight"),
            ("「📊 Excel (.xlsx)」(自動最適欄寬)、「📂 CSV (.csv)」、「📄 LOG (.log)」、「📧 寄送巡檢報告」與「✖ 關閉」。\n\n", "normal")
        ]
        
        for item in content:
            txt.insert(tk.END, item[0], item[1])
        txt.config(state="disabled")

    def build_troubleshoot_tab(self, parent):
        txt = self._create_scrollable_text(parent)
        
        content = [
            ("🔧 網路故障診斷、防假告警與系統維護 S.O.P\n", "title"),
            ("="*60 + "\n\n", "subtitle"),

            ("1. 防假告警三重抑制機制 SOP (False Alert Suppression)\n", "subtitle"),
            ("• 觀念背景: ", "bold"),
            ("網路中常因 Wi-Fi 訊號微弱、Switch 暫時擁塞造成單次封包遺失 (Jitter)，隨意發信會造成告警疲勞。\n", "normal"),
            ("• 系統防假告警三重防線:\n", "bold"),
            ("  1. 連續失敗計數門檻 (預設 3 次): 首次超時僅計數加 1，卡片變黃預警，但「嚴格抑制發信」，動態牆輸出 [FALSE-ALERT-SUPPRESSED]。\n", "normal"),
            ("  2. 二次雙重驗證 (Double-Check Revalidation): 計數達 3 次時，背景自動發動獨立二次複驗探針。若成功則重置計數；若仍失敗，始判定為真實斷線！\n", "normal"),
            ("  3. 告警冷卻倒數 (Cooldown，預設 10 分鐘): 正式判定斷線發信後啟動冷卻倒數，防止郵件轟炸；節點恢復後自動寄送復原通知並解除冷卻。\n\n", "normal"),

            ("2. 突發斷線告警快速排查 SOP\n", "subtitle"),
            ("• 排查步驟 SOP:\n", "bold"),
            ("  Step 1. 頂部橫幅處置: 觀察頂部「🚨 警告：目前共有 X 個網路節點連線中斷！」，點擊「🔥 僅顯示斷線節點」過濾主畫面。\n", "normal"),
            ("  Step 2. 雙擊速查區跳轉: 在【服務連線狀態】下方的「🚨 異常節點速查區」雙擊該故障列，系統自動提取 IP 跳轉至【單點診斷】。\n", "normal"),
            ("  Step 3. 執行深度體檢: 點擊「開始深度體檢」，檢視 10 次 Ping 之 Jitter 抖動值與 8 大常規 Port 連通性。\n", "normal"),
            ("  Step 4. 判讀結果:\n", "normal"),
            ("    - 若 TCP Port (如 80/443/3389) 連通但 ICMP Ping 不通: 代表目標防火牆阻擋 ICMP 回應，設備本體運作正常。\n", "code"),
            ("    - 若 TCP 與 ICMP 均不通: 代表主機當機、實體網路線鬆脫或交換機 Port 異常。\n\n", "code"),

            ("3. TraceRoute 路由跳數排查 SOP (Hop-by-Hop Analysis)\n", "subtitle"),
            ("• 排查時機: ", "bold"),
            ("設備回應延遲突然飆高 (>150ms)、跨廠區專線或 VPN 連線品質下降、持續丟包。\n", "normal"),
            ("• 診斷步驟 SOP:\n", "bold"),
            ("  Step 1. 進入【單點診斷與萬用排查】，輸入異常目標 IP 或 Hostname。\n", "normal"),
            ("  Step 2. 點擊按鈕「TraceRoute」(或點擊「開始深度體檢」)。\n", "normal"),
            ("  Step 3. 判讀 15 Hop 逐跳結果:\n", "normal"),
            ("    - Hop 1 ~ Hop 2 延遲飆高: 本機網卡或第一線交換機閘道過載或實體線路不良。\n", "code"),
            ("    - Hop 3 ~ Hop 5 延遲飆高: 跨廠區專線 (MPLS)、VPN 路由器頻寬吃滿或加密隧道壅塞。\n", "code"),
            ("    - 後續 Hop 出現 * * * Request timed out: 該節點防火牆禁 Ping 或該段路由中斷。\n\n", "code"),

            ("4. DNS 名稱解析與 PTR 反向查詢診斷 SOP\n", "subtitle"),
            ("• 排查時機: ", "bold"),
            ("無法解析 Hostname、網域逾時、懷疑 IP 衝突或主機更名未同步。\n", "normal"),
            ("• 診斷步驟 SOP:\n", "bold"),
            ("  Step 1. 進入【單點診斷與萬用排查】，點擊「NSLookup」檢查正向 A 記錄 (Hostname -> IP)。\n", "normal"),
            ("  Step 2. 點擊「開始深度體檢」，檢查右側「DNS 反解資訊」之 PTR 主機名是否與預期相符。\n", "normal"),
            ("  Step 3. 若解析異常，請於終端機執行 ipconfig /flushdns 清除 Windows 快取，或至【平台設定】檢查測試網卡之 DNS 伺服器設定。\n\n", "normal"),

            ("5. 系統備份與跨機移轉 SOP (Disaster Recovery)\n", "subtitle"),
            ("• 核心設定檔結構:\n", "bold"),
            ("  - config.yaml: 記錄所有設備節點、IP、Hostname、群組與樓層標籤。\n", "code"),
            ("  - app_settings.yaml: 記錄平台核心參數、網卡選定、收件名單與郵件範本。\n", "code"),
            ("  - scheduled_tasks.yaml: 記錄所有預約定時巡檢排程任務。\n", "code"),
            ("• 原子寫入與 .bak 自動備份機制:\n", "bold"),
            ("  系統寫入 YAML 時均採用 .tmp 暫存檔與 .bak 自動備份機制。若遇突發斷電，系統重啟時自動自 .bak 檔自癒還原，防止設定檔損毀為 0 位元組。\n", "normal"),
            ("• 手動備份與跨機移轉 SOP:\n", "bold"),
            ("  - 手動備份: 複製 config.yaml、app_settings.yaml、scheduled_tasks.yaml 三個檔案至安全位置。\n", "normal"),
            ("  - 系統移轉 / 還原: 將三個檔案複製至新電腦程式目錄下，啟動程式即可 100% 完整無縫還原所有資產、參數與排程！\n", "normal")
        ]
        
        for item in content:
            txt.insert(tk.END, item[0], item[1])
        txt.config(state="disabled")

class ScrollableContainer(tk.Frame):
    """自適應滾動容器 (確保小螢幕與筆電環境下所有控制項與底部按鈕 100% 可見)"""
    def __init__(self, parent, bg_color="#0B0F19", *args, **kwargs):
        super().__init__(parent, bg=bg_color, *args, **kwargs)
        self.canvas = tk.Canvas(self, bg=bg_color, highlightthickness=0, bd=0)
        self.scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview, style="Vertical.TScrollbar")
        self.scrollable_content = tk.Frame(self.canvas, bg=bg_color)
        
        self.canvas_window = self.canvas.create_window((0, 0), window=self.scrollable_content, anchor="nw")
        
        self.scrollable_content.bind("<Configure>", self._on_content_configure)
        self.canvas.bind("<Configure>", self._on_canvas_configure)
        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        
        self.canvas.pack(side="left", fill="both", expand=True)
        self.scrollbar.pack(side="right", fill="y")
        
        self._bind_mousewheel(self)
        self._bind_mousewheel(self.scrollable_content)

    def _on_content_configure(self, event=None):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas_configure(self, event):
        canvas_width = event.width
        self.canvas.itemconfig(self.canvas_window, width=canvas_width)

    def _bind_mousewheel(self, widget):
        widget.bind("<MouseWheel>", self._on_mousewheel, add="+")
        for child in widget.winfo_children():
            self._bind_mousewheel(child)

    def _on_mousewheel(self, event):
        if self.canvas.winfo_exists():
            self.canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

class NetworkMonitorApp:
    def __init__(self, root):
        os.chdir(get_app_dir())
        self.root = root
        self.root.title("網路維運與自動化巡檢系統 (Enterprise NOC Suite v2.0)")
        self.root.update_idletasks()
        
        screen_w = self.root.winfo_screenwidth()
        screen_h = self.root.winfo_screenheight()
        
        # 智能適應筆記型電腦 (1366x768, 1080p@125%/150% 縮放, 720p/800p) 與大螢幕
        self.is_compact = (screen_h <= 850 or screen_w <= 1366)
        
        w = min(1480, max(860, int(screen_w * (0.94 if self.is_compact else 0.88))))
        h = min(880, max(520, int(screen_h * (0.90 if self.is_compact else 0.85))))
        x = max(0, (screen_w - w) // 2)
        y = max(0, (screen_h - h) // 2)
        
        self.root.geometry(f"{w}x{h}+{x}+{y}")
        self.root.minsize(820, 480)
        self.root.state('normal')
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()
        
        apply_app_icon(self.root)
        
        self.bg_color = "#0B0F19"         # 深邃黑藍
        self.panel_color = "#161E2E"      # 莫蘭迪暗藍灰面板
        self.card_bg = "#1F2937"          # 卡片背景
        self.border_color = "#2A364F"     # 柔和邊框
        self.text_primary = "#F3F4F6"     # 主文字 (柔白)
        self.text_muted = "#9CA3AF"       # 靜謐灰次要文字
        
        self.color_online = "#2A9D8F"     # 靜謐翡翠綠
        self.color_warning = "#D97706"    # 柔和琥珀金
        self.color_offline = "#C85A65"    # 莫蘭迪玫瑰紅
        self.color_offline_active = "#9E3B4D" # 莫蘭迪深緋紅
        self.color_disabled = "#4B5563"   # 啞光灰
        self.color_accent = "#38BDF8"     # 靜謐天空藍
        self.color_purple = "#8B5CF6"     # 柔紫
        
        self.root.configure(bg=self.bg_color)
        
        self.font_family = "芫荽"
        if self.is_compact:
            self.font_h1 = ("芫荽", 11, "bold")
            self.font_h2 = ("芫荽", 10, "bold")
            self.font_h3 = ("芫荽", 9)
            self.font_btn = ("芫荽", 9, "bold")
            self.font_code = ("Consolas", 9)
        else:
            self.font_h1 = ("芫荽", 13, "bold")
            self.font_h2 = ("芫荽", 11, "bold")
            self.font_h3 = ("芫荽", 10)
            self.font_btn = ("芫荽", 10, "bold")
            self.font_code = ("Consolas", 10) 
        
        app_dir = get_app_dir()
        self.config_file = os.path.join(app_dir, "config.yaml")
        self.app_settings_file = os.path.join(app_dir, "app_settings.yaml") 
        self.scheduled_tasks_file = os.path.join(app_dir, "scheduled_tasks.yaml")

        self.scheduled_tasks = []
        self.executed_slots = set()
        
        self.targets = {}
        self.history = {}
        self.current_status = {}
        self.fail_counters = {} 
        self.alert_cooldowns = {}      
        self.alert_backoff_counts = {}  # 累進制告警次數 (10 -> 15 -> 20 ... -> 60 分鐘，復原歸零)
        self.alerted_nodes = set()     
        self.analyzing_nodes = set()
        self.available_nics = []
        self.outlook_info = {
            'type': 'none',
            'display_name': '偵測中...',
            'is_classic_running': False,
            'is_new_running': False,
            'com_available': False,
            'ms_outlook_protocol': False,
            'mailto_protocol': False
        }
        self.selected_nic_info = {}
        self.start_time = datetime.now()
        self.total_pings_sent = 0
        self.total_pings_failed = 0
        self.suppressed_false_alarms = 0 
        self.search_filter_text = ""
        self.selected_group_filter = "所有資產群組"
        self.log_search_filter_text = ""
        self.show_real_ip = True
        self.fault_times = {}
        self.lock = threading.RLock()
        self._save_io_lock = threading.Lock()
        self._save_config_timer = None
        self._config_dirty = False
        
        # 分頁延遲渲染 (Lazy Rendering) 標記，避免隱藏分頁白做重繪拖慢系統
        self._dirty_tabs = {'dashboard': True, 'status': True, 'check_detail': True, 'groups': True}
        self._last_banner_update = 0.0
        self._cd_log_buffers = {}
        
        # 排序狀態記憶
        self.current_sort_col = None
        self.current_sort_reverse = False

        # 大範圍斷線風暴抑制 (Circuit Breaker + 累進制冷卻)
        self.storm_alert_active = False
        self.storm_alert_last_time = 0
        self.storm_alert_count = 0
        self.storm_offline_ips = set()
        
        self.app_settings = {
            'log_path': app_dir,
            'tester_name': 'IT 網管工程師',
            'report_recipient': '',
            'alert_recipient': '',
            'cc_email': '',
            'alert_cc_email': '',
            'report_cc_email': '',
            'ping_count': 1,            # 自訂每個站點 Ping 測試次數
            'max_workers': 50,          # 自訂併發 Thread 數 (動態擴縮上限 50)
            'tracert_threshold': 60,
            'alert_threshold': 3,
            'cooldown_minutes': 10,     
            'enable_double_check': True,
            'enable_beep': True,
            'selected_nic_index': 0,
            'selected_nic_display': '',
            'selected_nic_ip': '',
            'selected_nic_mac': '',
            'selected_nic_gateway': '',
            'selected_nic_name': '',
            'email_templates': dict(DEFAULT_EMAIL_TEMPLATES)
        }
        
        # 開啟程式時預設還沒開始監控！由使用者點擊按鈕決定
        self.monitoring = False
        self.scan_interval = 5 
        self.history_limit = 50
        self.selected_ip = None
        self.tiles = {}
        self.cd_terminals = {} 
        self.current_viewing_log = None 
        self.show_only_offline = False
        
        self.auto_load_app_settings()
        self.setup_logging()
        self.auto_load_config()
        self.auto_load_scheduled_tasks()

        # 非同步背景載入 heavy 初始化任務 (網卡 ipconfig /all & Outlook 偵測)
        threading.Thread(target=self._bg_refresh_nics, daemon=True).start()
        threading.Thread(target=self._bg_detect_outlook, daemon=True).start()
        
        self.setup_theme()
        self.build_global_controls()
        self.build_alert_banner()
        self.build_main_tabs()
        
        self.monitor_thread = threading.Thread(target=self.ping_loop, daemon=True)
        self.monitor_thread.start()
        
        self.start_schedule_checker()
        self.root.after(10000, self.auto_refresh_logs)
        self.root.after(5000, lambda: threading.Thread(target=self._bg_cleanup_old_logs_and_reports, daemon=True).start())
        self.root.protocol("WM_DELETE_WINDOW", self._on_app_close)

    def _bg_cleanup_old_logs_and_reports(self, retention_days=30):
        """背景自動清理超過 30 天的舊巡檢報告與告警 Log，防止大量小檔拖慢系統與塞爆磁碟"""
        try:
            cutoff_ts = time.time() - (retention_days * 86400)
            target_dirs = [self.get_reports_dir(), self.get_alert_logs_dir()]
            removed = 0
            for d in target_dirs:
                if not d or not os.path.isdir(d):
                    continue
                for fname in os.listdir(d):
                    if not fname.lower().endswith(('.log', '.csv', '.xlsx')):
                        continue
                    fpath = os.path.join(d, fname)
                    try:
                        if os.path.isfile(fpath) and os.path.getmtime(fpath) < cutoff_ts:
                            os.remove(fpath)
                            removed += 1
                    except Exception:
                        pass
            if removed > 0 and hasattr(self, 'monitor_logger'):
                self.monitor_logger.info(f"🧹 [自動維運清理] 已自動清除 {removed} 筆超過 {retention_days} 天之歷史報告與告警 Log 檔案。")
        except Exception:
            pass

    def _on_app_close(self):
        """防誤關確認 (監控中提醒) + 視窗關閉前強制將排隊中的設定檔寫入磁碟"""
        if getattr(self, 'monitoring', False):
            if not messagebox.askyesno(
                "防誤關確認",
                "目前「持續背景網路監控」正在運行中！\n\n確定要停止監控並關閉程式嗎？\n（若只是想暫時隱藏視窗，請點選「否」並使用最小化按鈕）"
            ):
                return
        try:
            if getattr(self, '_config_dirty', False):
                self.save_config(immediate=True)
        except Exception:
            pass
        self.root.destroy()

    def _bg_refresh_nics(self):
        self.refresh_available_nics()
        try:
            self.root.after(0, self._on_nics_refreshed)
        except Exception:
            pass

    def _on_nics_refreshed(self):
        if hasattr(self, 'nic_combo'):
            nic_values = [n['display'] for n in self.available_nics]
            self.nic_combo['values'] = nic_values
            saved_idx = self.app_settings.get('selected_nic_index', 0)
            if saved_idx < len(nic_values):
                self.nic_combo.current(saved_idx)
            elif nic_values:
                self.nic_combo.current(0)
            self.update_selected_nic(save_settings=False)

    def _bg_detect_outlook(self):
        info = detect_outlook_type()
        self.outlook_info = info
        try:
            self.root.after(0, self._on_outlook_detected)
        except Exception:
            pass

    def _on_outlook_detected(self):
        if hasattr(self, 'lbl_outlook_status') and self.outlook_info:
            self.lbl_outlook_status.config(text=f"偵測到的郵件客戶端: {self.outlook_info.get('display_name', '')}")

    def get_dynamic_max_workers(self, target_count=None):
        """Dynamic ThreadPool Scaling: Set max_workers dynamically based on target node count: min(max_workers, max(10, len(targets) // 5)), cap up to 50."""
        if target_count is None:
            with self.lock:
                target_count = len([ip for ip, d in self.targets.items() if d.get('enabled', True)])
        configured = self.app_settings.get('max_workers', 50)
        calc = max(10, target_count // 5)
        return min(configured, min(50, calc))

    # ================= 網卡偵測與選取 =================
    def refresh_available_nics(self):
        nics = []
        try:
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            output = subprocess.check_output(["ipconfig", "/all"], startupinfo=startupinfo, text=True, errors='replace')
            
            adapters = re.split(r'\r?\n\r?\n(?=[^\s].*?:)', output)
            for adapter in adapters:
                name_match = re.search(r'^(?:Ethernet adapter|Wireless LAN adapter|以太網卡|乙太網路卡|無線局域網適配器|無線區域網路介面卡|區域連線|無線網路連線)\s+(.*?):', adapter, re.MULTILINE | re.IGNORECASE)
                if not name_match:
                    name_match = re.search(r'^([^\r\n]+?):', adapter, re.MULTILINE)
                
                ip_match = re.search(r'(?:IPv4.*|IP Address.*):\s*([\d\.]+)', adapter)
                mac_match = re.search(r'(?:實體位址|物理地址|Physical Address).*\s*:\s*([A-F0-9-]+)', adapter, re.IGNORECASE)
                gw_match = re.search(r'(?:預設閘道|默认网关|Default Gateway).*\s*:\s*([\d\.]+)', adapter)
                dns_match = re.search(r'(?:DNS 伺服器|DNS 服务器|DNS Servers).*\s*:\s*([\d\.]+)', adapter)
                
                if ip_match:
                    nic_name = name_match.group(1).strip() if name_match else "網路介面"
                    ip = ip_match.group(1).strip()
                    mac = mac_match.group(1).strip() if mac_match else "未知"
                    gw = gw_match.group(1).strip() if gw_match else "未設定"
                    dns = dns_match.group(1).strip() if dns_match else "未設定"
                    
                    if not ip.startswith("127."):
                        nics.append({
                            "display": f"{nic_name} ({ip})",
                            "name": nic_name,
                            "ip": ip,
                            "mac": mac,
                            "gateway": gw,
                            "dns": dns
                        })
        except Exception as e:
            logging.error(f"解析網卡失敗: {e}")
            
        if not nics:
            local_ip = self.get_local_ip()
            nics.append({
                "display": f"預設網卡 ({local_ip})",
                "name": "預設網卡",
                "ip": local_ip,
                "mac": "未知",
                "gateway": "未知",
                "dns": "未知"
            })
        self.available_nics = nics

    def update_selected_nic(self, event=None, save_settings=True):
        if not self.available_nics: return
        idx = self.nic_combo.current() if hasattr(self, 'nic_combo') and self.nic_combo.current() >= 0 else 0
        idx = min(idx, len(self.available_nics) - 1)
        
        selected = self.available_nics[idx]
        self.selected_nic_info = selected
        self.app_settings['selected_nic_index'] = idx
        self.app_settings['selected_nic_display'] = selected['display']
        self.app_settings['selected_nic_name'] = selected['name']
        self.app_settings['selected_nic_ip'] = selected['ip']
        self.app_settings['selected_nic_mac'] = selected['mac']
        self.app_settings['selected_nic_gateway'] = selected['gateway']
        
        if hasattr(self, 'lbl_nic_ip'):
            self.lbl_nic_ip.config(text=f"IP 位址:\t{selected['ip']}")
            self.lbl_nic_mac.config(text=f"MAC 位址:\t{selected['mac']}")
            self.lbl_nic_gateway.config(text=f"預設閘道:\t{selected['gateway']}")
            self.lbl_nic_dns.config(text=f"DNS 伺服器:\t{selected['dns']}")
        if save_settings:
            self.save_app_settings(show_message=False)

    def get_local_ip(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except: return "127.0.0.1"

    # ================= 專屬白話文百科彈窗 =================
    def show_beginner_guide(self, initial_tab=0):
        HelpEncyclopediaWindow(self.root, initial_tab=initial_tab)

    def show_tutorial(self, section):
        HelpEncyclopediaWindow(self.root, initial_tab=1)

    # ================= 雙軌 Log 系統 =================
    def get_valid_log_dir(self):
        """動態解析與驗證日誌根目錄，確保跨機攜帶性與路徑存在"""
        log_dir = self.app_settings.get('log_path')
        app_dir = get_app_dir()
        if not log_dir:
            return app_dir
        if not os.path.isabs(log_dir):
            log_dir = os.path.abspath(os.path.join(app_dir, log_dir))
        if not os.path.exists(log_dir):
            try:
                os.makedirs(log_dir, exist_ok=True)
            except Exception:
                return app_dir
        return log_dir

    def get_reports_dir(self):
        """取得巡檢報告專屬資料夾 (log_path/reports/)，不存在則自動建立"""
        base_dir = self.get_valid_log_dir()
        r_dir = os.path.join(base_dir, "reports")
        os.makedirs(r_dir, exist_ok=True)
        return r_dir

    def get_alert_logs_dir(self):
        """取得告警與系統日誌專屬資料夾 (log_path/alert_logs/)，不存在則自動建立"""
        base_dir = self.get_valid_log_dir()
        a_dir = os.path.join(base_dir, "alert_logs")
        os.makedirs(a_dir, exist_ok=True)
        return a_dir

    def organize_existing_loose_reports(self):
        """自動整理與歸檔過往散落在根目錄的舊報告與 Log 檔至 reports/ 與 alert_logs/ 子資料夾"""
        try:
            base_dir = self.get_valid_log_dir()
            if not os.path.exists(base_dir): return
            r_dir = self.get_reports_dir()
            a_dir = self.get_alert_logs_dir()
            
            for item in os.listdir(base_dir):
                item_path = os.path.join(base_dir, item)
                if not os.path.isfile(item_path): continue
                
                # 巡檢報告檔 -> 歸檔至 reports/
                if (item.startswith("SingleTest_") or item.startswith("ScheduleTest_")) and (item.endswith(".csv") or item.endswith(".xlsx") or item.endswith(".log")):
                    target_path = os.path.join(r_dir, item)
                    try: shutil.move(item_path, target_path)
                    except Exception: pass
                # 告警與系統輪轉日誌 -> 歸檔至 alert_logs/
                elif (item.startswith("Alert_") or item.startswith("MonitorLog")) and (item.endswith(".log") or item.endswith(".csv")):
                    target_path = os.path.join(a_dir, item)
                    try: shutil.move(item_path, target_path)
                    except Exception: pass
        except Exception as e:
            logging.error(f"歸檔舊報告失敗: {e}")

    def setup_logging(self):
        log_dir = self.get_valid_log_dir()
        alert_dir = self.get_alert_logs_dir()
        self.organize_existing_loose_reports()

        base_log = os.path.join(alert_dir, "MonitorLog")
        if hasattr(self, '_current_log_dir') and self._current_log_dir == alert_dir and hasattr(self, 'monitor_logger') and self.monitor_logger.handlers:
            return
        self._current_log_dir = alert_dir
        self.monitor_logger = logging.getLogger("MonitorLogger")
        self.monitor_logger.setLevel(logging.INFO)
        if self.monitor_logger.handlers:
            for h in list(self.monitor_logger.handlers):
                try: h.close()
                except: pass
            self.monitor_logger.handlers.clear()
            
        handler = TimedRotatingFileHandler(filename=base_log, when="midnight", interval=1, backupCount=30, encoding='utf-8')
        handler.suffix = "_%Y-%m-%d.log"
        handler.extMatch = re.compile(r"_\d{4}-\d{2}-\d{2}\.log$")
        handler.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] %(message)s', datefmt='%Y-%m-%d %H:%M:%S'))
        self.monitor_logger.addHandler(handler)
        self.monitor_logger.info("=== 系統啟動 (背景程式已就緒) ===")
        self.current_monitor_file = base_log + datetime.now().strftime("_%Y-%m-%d.log")

    def auto_refresh_logs(self):
        if hasattr(self, 'scan_log_files'):
            self.scan_log_files()
        self.root.after(10000, self.auto_refresh_logs)

    def generate_single_test_report_files(self, csv_rows):
        """同時產生 XLSX (Excel 自動最適欄寬), CSV 檔與 LOG 對齊檔 (儲存於 reports/ 子資料夾，報告中 IP 100% 隱蔽)"""
        reports_dir = self.get_reports_dir()
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        xlsx_file_name = os.path.join(reports_dir, f"SingleTest_{timestamp}.xlsx")
        csv_file_name = os.path.join(reports_dir, f"SingleTest_{timestamp}.csv")
        log_file_name = os.path.join(reports_dir, f"SingleTest_{timestamp}.log")
        
        nic_name = self.app_settings.get('selected_nic_name', '預設網卡')
        nic_mac = self.app_settings.get('selected_nic_mac', '未知')
        now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        # 1. 寫入 XLSX (使用 openpyxl 建立並自動計算最適欄寬)
        try:
            wb = openpyxl.Workbook()
            ws = wb.active
            ws.title = "單次巡檢報告"

            font_header_title = Font(name="微軟正黑體", size=14, bold=True, color="1E3A8A")
            font_table_hdr = Font(name="微軟正黑體", size=11, bold=True, color="FFFFFF")
            fill_table_hdr = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
            align_center = Alignment(horizontal="center", vertical="center")

            ws.append(["=== 網路單次巡檢報告 (IP 已隱蔽) ==="])
            ws.cell(row=1, column=1).font = font_header_title
            
            ws.append(["測試時間:", now_str, "測試網卡:", nic_name])
            ws.append(["巡檢目標總數:", len(csv_rows)])
            ws.append([])

            table_start_row = 5
            headers = ["設備名稱(Hostname)", "資產群組", "樓層標籤", "測試結果", "回應延遲(ms)", "測試時間"]
            ws.append(headers)
            
            for c_idx in range(1, len(headers) + 1):
                cell = ws.cell(row=table_start_row, column=c_idx)
                cell.font = font_table_hdr
                cell.fill = fill_table_hdr
                cell.alignment = align_center

            for row_data in csv_rows:
                ws.append(row_data)

            # ✨ 自動計算最適欄寬 (考慮中文字顯示雙倍寬度)
            for col in ws.columns:
                max_w = 0
                col_letter = get_column_letter(col[0].column)
                for cell in col:
                    if cell.row < table_start_row:
                        continue
                    val_str = str(cell.value) if cell.value is not None else ''
                    display_w = sum(2 if ord(c) > 127 else 1 for c in val_str)
                    if display_w > max_w: max_w = display_w
                ws.column_dimensions[col_letter].width = max(max_w + 5, 14)

            wb.save(xlsx_file_name)
        except Exception as e:
            logging.error(f"寫入 XLSX 報告失敗: {e}")
        
        # 2. 寫入 CSV
        try:
            with open(csv_file_name, 'w', newline='', encoding='utf-8-sig') as f:
                writer = csv.writer(f)
                writer.writerow(["=== 網路單次巡檢 CSV 戰情報告 (IP 已隱蔽) ==="])
                writer.writerow(["測試時間", now_str])
                writer.writerow(["測試發送網卡", nic_name])
                writer.writerow(["巡檢節點總數", len(csv_rows)])
                writer.writerow([])
                writer.writerow(["設備名稱(Hostname)", "資產群組", "樓層標籤", "測試結果", "回應延遲(ms)", "測試時間"])
                for row in csv_rows:
                    writer.writerow(row)
                f.flush()
                try: os.fsync(f.fileno())
                except: pass
        except Exception as e:
            logging.error(f"寫入 CSV 報告失敗: {e}")

        # 3. 寫入欄寬自動適應對齊的 LOG 純文字報告
        try:
            def get_vis_w(text):
                return sum(2 if ord(c) > 127 else 1 for c in str(text))

            def pad_vis(text, target_w):
                s = str(text)
                vis_w = get_vis_w(s)
                return s + ' ' * max(0, target_w - vis_w)

            name_w = max([get_vis_w(r[0]) for r in csv_rows] + [get_vis_w('設備名稱(Hostname)')]) + 2
            grp_w = max([get_vis_w(r[1]) for r in csv_rows] + [get_vis_w('資產群組')]) + 2
            flr_w = max([get_vis_w(r[2]) for r in csv_rows] + [get_vis_w('樓層標籤')]) + 2

            h_name = pad_vis('設備名稱(Hostname)', name_w)
            h_grp = pad_vis('資產群組', grp_w)
            h_flr = pad_vis('樓層標籤', flr_w)
            h_res = pad_vis('測試結果', 14)
            h_lat = pad_vis('回應延遲', 10)
            
            with open(log_file_name, 'w', encoding='utf-8') as f:
                f.write(f"=== 網路單次巡檢欄寬自動適應報告 (.LOG 格式, IP 已隱蔽) ===\n")
                f.write(f"測試時間: {now_str}\n")
                f.write(f"測試發送網卡: {nic_name} (MAC: {nic_mac})\n")
                f.write(f"巡檢節點總數: {len(csv_rows)}\n")
                f.write("=" * (name_w + grp_w + flr_w + 50) + "\n")
                f.write(f"{h_name} | {h_grp} | {h_flr} | {h_res} | {h_lat} | {'測試時間'}\n")
                f.write("-" * (name_w + grp_w + flr_w + 50) + "\n")
                for r in csv_rows:
                    r0 = pad_vis(r[0], name_w)
                    r1 = pad_vis(r[1], grp_w)
                    r2 = pad_vis(r[2], flr_w)
                    r3 = pad_vis(r[3], 14)
                    r4 = pad_vis(r[4], 10)
                    f.write(f"{r0} | {r1} | {r2} | {r3} | {r4} | {str(r[5])}\n")
                f.write("=" * (name_w + grp_w + flr_w + 50) + "\n")
                f.flush()
                try: os.fsync(f.fileno())
                except: pass
        except Exception as e:
            logging.error(f"寫入 LOG 報告失敗: {e}")

        if hasattr(self, 'scan_log_files'): self.root.after(0, self.scan_log_files)
        return xlsx_file_name, csv_file_name, log_file_name

    # ================= Email 範本與渲染引擎 =================
    def get_email_template(self, key):
        templates = self.app_settings.get('email_templates', {})
        if key in templates:
            return templates[key]
        return DEFAULT_EMAIL_TEMPLATES.get(key, "")

    def render_email_content(self, template_key, context_dict):
        sub_pattern = self.get_email_template(f"{template_key}_subject")
        body_pattern = self.get_email_template(f"{template_key}_body")
        
        try: subject = sub_pattern.format(**context_dict)
        except: subject = sub_pattern
            
        try: body = body_pattern.format(**context_dict)
        except: body = body_pattern
            
        return subject, body

    # ================= 二次快速驗證 (Double-Check) 與 郵件告警 =================
    def double_check_target(self, ip):
        """二次快速驗證 Ping (避免瞬斷假告警)"""
        for _ in range(3):
            lat = self.get_latency_via_ping(ip, count=1)
            if lat is not None:
                return True 
            time.sleep(0.3)
        return False 

    def detect_outlook_type(self):
        """呼叫全域 detect_outlook_type() 取得 Outlook 客戶端環境資訊，優先使用快取數據"""
        if hasattr(self, 'outlook_info') and self.outlook_info and self.outlook_info.get('display_name') != '偵測中...':
            return self.outlook_info
        self.outlook_info = detect_outlook_type()
        return self.outlook_info

    def dispatch_email(self, recipient, subject, body, attachment=None, auto_send=False, custom_cc=None, is_report=False):
        """Standard Classic Outlook Win32 COM 郵件發送引擎 (支援多收件人、原生簽名檔保留、報告與告警 CC 副本拆分及附件自動夾帶)"""
        if not recipient:
            self.monitor_logger.warning("取消寄信：未設定收件人")
            if not auto_send: messagebox.showwarning("警告", "未設定收件人，無法產生郵件。")
            return False

        def clean_addrs(raw_str):
            if not raw_str: return ""
            items = [a.strip() for a in re.split(r'[,;;\s]+', str(raw_str)) if a.strip()]
            return "; ".join(items)

        to_addrs = clean_addrs(recipient)

        if custom_cc is not None:
            cc_target = custom_cc
        elif is_report:
            cc_target = self.app_settings.get('report_cc_email') or self.app_settings.get('cc_email', '')
        else:
            cc_target = self.app_settings.get('alert_cc_email') or self.app_settings.get('cc_email', '')

        cc_addrs = clean_addrs(cc_target)

        # 優先選擇 Classic Outlook Win32 COM 發信引擎
        try:
            try:
                import pythoncom
                pythoncom.CoInitialize()
            except Exception:
                pass
            import win32com.client
            outlook = win32com.client.Dispatch('Outlook.Application')
            mail = outlook.CreateItem(0)  # 0: olMailItem
            mail.To = to_addrs
            if cc_addrs:
                mail.CC = cc_addrs
            mail.Subject = subject

            if auto_send:
                mail.Body = body
                if attachment and os.path.exists(attachment):
                    mail.Attachments.Add(os.path.abspath(attachment))
                mail.Send()
                self.monitor_logger.info(f"已成功發送郵件 (Classic Outlook COM) 至: {to_addrs}")
            else:
                # 1. 預先觸發 Display() 以載入 Outlook 預設原生圖文簽名檔
                mail.Display()

                # 2. 擷取原生簽名檔 HTML 並結合報告內文
                signature_html = mail.HTMLBody or ""
                body_html = f"<div style='font-family: Microsoft JhengHei, Consolas, Arial, sans-serif; font-size: 11pt;'>{body.replace('\n', '<br>')}</div><br><br>"
                mail.HTMLBody = body_html + signature_html

                # 3. 自動附加報告附件 (.xlsx / .log / .csv)
                if attachment and os.path.exists(attachment):
                    mail.Attachments.Add(os.path.abspath(attachment))

                self.monitor_logger.info(f"已成功開啟 Outlook 草稿視窗 (Classic Outlook COM，保留原生簽名檔與附件) 至: {to_addrs}")
            return True
        except Exception as e_com:
            self.monitor_logger.warning(f"Classic Outlook COM 發送不可用或異常 ({e_com})，切換至備援發信機制...")

        # 備援 1: Direct SMTP (若設定檔中有配置 SMTP 伺服器)
        smtp_server = self.app_settings.get('smtp_server')
        if smtp_server:
            try:
                import smtplib
                from email.mime.multipart import MIMEMultipart
                from email.mime.text import MIMEText
                from email.mime.base import MIMEBase
                from email import encoders

                msg = MIMEMultipart()
                sender = self.app_settings.get('sender_email') or 'noc-alert@company.com'
                msg['From'] = sender
                msg['To'] = to_addrs
                if cc_addrs: msg['Cc'] = cc_addrs
                msg['Subject'] = subject

                html_content = f"""
                <html>
                <body style="font-family: Microsoft JhengHei, Arial, sans-serif; color: #1E293B;">
                    <div style="background-color: #F8FAFC; padding: 15px; border-radius: 8px; border: 1px solid #E2E8F0;">
                        <pre style="font-family: Consolas, monospace; font-size: 13px; white-space: pre-wrap;">{body}</pre>
                    </div>
                </body>
                </html>
                """
                msg.attach(MIMEText(html_content, 'html', 'utf-8'))

                if attachment and os.path.exists(attachment):
                    with open(attachment, 'rb') as f:
                        part = MIMEBase('application', 'octet-stream')
                        part.set_payload(f.read())
                    encoders.encode_base64(part)
                    filename = os.path.basename(attachment)
                    part.add_header('Content-Disposition', f'attachment; filename="{filename}"')
                    msg.attach(part)

                smtp_port = int(self.app_settings.get('smtp_port', 25))
                smtp_user = self.app_settings.get('smtp_user', '')
                smtp_pass = self.app_settings.get('smtp_password', '')
                use_tls = self.app_settings.get('smtp_use_tls', False)

                server = smtplib.SMTP(smtp_server, smtp_port, timeout=10)
                if use_tls: server.starttls()
                if smtp_user and smtp_pass: server.login(smtp_user, smtp_pass)

                recipients_list = [a.strip() for a in (to_addrs + ";" + cc_addrs).split(';') if a.strip()]
                server.sendmail(sender, recipients_list, msg.as_string())
                server.quit()
                self.monitor_logger.info(f"已發送警報/巡檢信 (Direct SMTP 備援) 至: {to_addrs}")
                return True
            except Exception as e_smtp:
                self.monitor_logger.warning(f"Direct SMTP 備援發送失敗: {e_smtp}")

        # 備援 2: 系統預設 mailto: 協議 (僅限手動點擊寄信，嚴禁在背景自動告警 auto_send 時喚起，防止斷線彈窗卡死)
        if auto_send:
            self.monitor_logger.error(f"【防護攔截】Classic Outlook COM 與 SMTP 均不可用。為防止半夜大量斷線彈出大量 mailto 視窗卡死系統，已自動抑制 mailto 喚起。郵件已記錄於系統排查日誌。")
            return False

        import urllib.parse
        query = []
        if cc_addrs: query.append(f"cc={urllib.parse.quote(cc_addrs)}")
        if subject: query.append(f"subject={urllib.parse.quote(subject)}")
        if body: query.append(f"body={urllib.parse.quote(body)}")

        uri = f"mailto:{urllib.parse.quote(to_addrs)}?" + "&".join(query)
        abs_attach_path = os.path.abspath(attachment) if (attachment and os.path.exists(attachment)) else None

        try:
            import webbrowser
            webbrowser.open(uri)
            self.monitor_logger.info(f"已呼叫 mailto: 協議開啟郵件撰寫視窗至: {to_addrs}")

            if abs_attach_path:
                try:
                    self.root.clipboard_clear()
                    self.root.clipboard_append(abs_attach_path)
                    self.root.update()
                except Exception: pass

                try:
                    subprocess.Popen(['explorer', '/select,', abs_attach_path])
                except Exception: pass
            return True
        except Exception as e_mailto:
            self.monitor_logger.error(f"郵件 mailto Dispatch 喚起失敗: {e_mailto}")
            messagebox.showerror("郵件喚起失敗", f"無法呼叫系統郵件客戶端: {e_mailto}")
            return False


    def send_recovery_email(self, ip, name, latency):
        """發送設備復原通知信件 (隱蔽 IP，僅顯示 Hostname；若節點處於維護靜音模式則略過寄信)"""
        with self.lock:
            target_info = self.targets.get(ip, {})
            if target_info.get('muted', False):
                self.monitor_logger.info(f"🔇 [維護靜音復原] {name} 已恢復連線 ({latency}ms)，因處於維護靜音模式故不寄送復原信。")
                return
            group = target_info.get('group', '預設群組')
            floor = target_info.get('floor', '未指定')

        tester = self.app_settings.get('tester_name', '系統自動通報')
        nic_name = self.app_settings.get('selected_nic_name', '預設網卡')
        now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        context = {
            'name': name,
            'group': group,
            'floor': floor,
            'latency': latency,
            'time': now_str,
            'nic_name': nic_name,
            'tester': tester
        }
        subject, body = self.render_email_content('recovery', context)
        
        alert_recipient = self.app_settings.get('alert_recipient', '').strip()
        if alert_recipient:
            self.dispatch_email(alert_recipient, subject, body, auto_send=True)

    def get_progressive_cooldown_minutes(self, sent_count):
        """累進制告警冷卻計算：初始 cooldown_minutes (預設 10 分鐘)，每多寄一封拉長 5 分鐘，上限 60 分鐘"""
        base_min = max(1, int(self.app_settings.get('cooldown_minutes', 10)))
        if sent_count <= 0:
            return 0
        return min(60, base_min + (sent_count - 1) * 5)

    def run_autopsy_and_alert(self, ip, name):
        try:
            now_ts = time.time()
            with self.lock:
                if self.targets.get(ip, {}).get('muted', False):
                    self.monitor_logger.info(f"🔇 [維護靜音中] {name} 已設為維護靜音模式，持續監控但略過告警信與蜂鳴器。")
                    return
                last_alert_ts = self.alert_cooldowns.get(ip, 0)
                sent_count = self.alert_backoff_counts.get(ip, 0)
                req_cooldown_min = self.get_progressive_cooldown_minutes(sent_count)
                if sent_count > 0 and (now_ts - last_alert_ts) < (req_cooldown_min * 60):
                    remain_min = max(1, int((req_cooldown_min * 60 - (now_ts - last_alert_ts)) // 60) + 1)
                    self.monitor_logger.info(f"[累進告警冷卻中] {name} 已發送 {sent_count} 次告警，目前冷卻間隔 {req_cooldown_min} 分鐘 (剩餘約 {remain_min} 分鐘)，抑制重複發信。")
                    return

            if self.app_settings.get('enable_double_check', True):
                self.monitor_logger.info(f"對 {name} 發動二次快速驗證 Ping...")
                if self.double_check_target(ip):
                    with self.lock:
                        self.suppressed_false_alarms += 1
                        self.fail_counters[ip] = 0
                    self.monitor_logger.info(f"🛡️ [假告警抑制成功] {name} 二次驗證恢復回應，已自動歸零並抑制假告警！")
                    return

            with self.lock:
                self.alert_cooldowns[ip] = now_ts
                self.alert_backoff_counts[ip] = self.alert_backoff_counts.get(ip, 0) + 1
                new_sent_count = self.alert_backoff_counts[ip]
                next_cooldown_min = self.get_progressive_cooldown_minutes(new_sent_count)
                self.alerted_nodes.add(ip)
                group = self.targets.get(ip, {}).get('group', '預設群組')
                floor = self.targets.get(ip, {}).get('floor', '未指定')

            self.monitor_logger.warning(f"【確認真實斷線】啟動 {name} 深度路由追蹤與排查 (第 {new_sent_count} 次告警，下次冷卻間隔：{next_cooldown_min} 分鐘)...")
            
            tester = self.app_settings.get('tester_name', '系統自動排查')
            nic_name = self.app_settings.get('selected_nic_name', '預設網卡')
            nic_mac = self.app_settings.get('selected_nic_mac', '未知')
            now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

            if self.app_settings.get('enable_beep', True):
                try:
                    import winsound
                    winsound.Beep(1000, 500)
                except: pass

            try:
                startupinfo = subprocess.STARTUPINFO()
                startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                tracert_output = subprocess.check_output(["tracert", "-d", "-h", "15", "-w", "800", ip], startupinfo=startupinfo, text=True, errors='replace')
            except Exception as e: tracert_output = f"TraceRoute 執行失敗: {str(e)}"
                
            try:
                startupinfo = subprocess.STARTUPINFO()
                startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                nslookup_output = subprocess.check_output(["nslookup", ip], startupinfo=startupinfo, text=True, errors='replace')
            except Exception: nslookup_output = f"NSLookup 執行失敗或無反解紀錄。"
                
            # 🔍 【需求4：AP DHCP 更換 IP 自動偵測修復】
            # 若 AP 取得新 IP，嘗試透過 NetBIOS/DNS 解析該 Hostname
            try:
                import socket
                resolved_ip = socket.gethostbyname(name.strip())
                if resolved_ip and resolved_ip != ip:
                    # 測試新 IP 是否能 Ping 通
                    new_lat = self.get_latency_via_ping(resolved_ip, count=1)
                    if new_lat is not None:
                        self.monitor_logger.warning(f"🔄 【AP 動態 IP 漫遊偵測】{name} 已由原 IP {ip} 自動更新為新 IP {resolved_ip} (延遲: {new_lat}ms)！已自動修正節點並抑制誤告警。")
                        with self.lock:
                            if ip in self.targets:
                                target_meta = self.targets.pop(ip)
                                self.targets[resolved_ip] = target_meta
                                self.fail_counters[resolved_ip] = 0
                                self.current_status[resolved_ip] = "PASS"
                                self.alerted_nodes.discard(ip)
                                self.alert_cooldowns.pop(ip, None)
                                self.alert_backoff_counts.pop(ip, None)
                                if ip in self.history:
                                    self.history[resolved_ip] = self.history.pop(ip)
                        self.save_config()
                        self.root.after(0, self.update_tree_structure)
                        self.root.after(0, self.rebuild_tiles)
                        self.root.after(0, self.rebuild_check_detail_terminals)
                        return
            except Exception:
                pass

            # 🛡️ 【需求5：大範圍斷線告警風暴抑制 (Circuit Breaker + 累進制冷卻 10 -> 15 -> ... -> 60 分鐘)】
            with self.lock:
                current_fail_nodes = [
                    k for k, v in self.current_status.items()
                    if v in ["斷線", "FAIL"] and not self.targets.get(k, {}).get('muted', False)
                ]
                is_storm = len(current_fail_nodes) >= 5

            if is_storm:
                now_storm_t = time.time()
                with self.lock:
                    req_storm_min = self.get_progressive_cooldown_minutes(self.storm_alert_count)
                    can_send_storm = (self.storm_alert_count == 0) or ((now_storm_t - self.storm_alert_last_time) >= (req_storm_min * 60))
                    if can_send_storm:
                        self.storm_alert_last_time = now_storm_t
                        self.storm_alert_active = True
                        self.storm_alert_count += 1
                        storm_seq = self.storm_alert_count
                        next_storm_min = self.get_progressive_cooldown_minutes(storm_seq)
                    else:
                        storm_seq = self.storm_alert_count
                        next_storm_min = req_storm_min

                if can_send_storm:
                    self.monitor_logger.critical(f"🚨 【告警風暴防護啟動】偵測到大範圍斷線 (共 {len(current_fail_nodes)} 個節點同時離線，第 {storm_seq} 次彙整通知，下次間隔 {next_storm_min} 分鐘)！")

                    storm_lines = []
                    with self.lock:
                        for f_ip in current_fail_nodes[:30]:
                            f_info = self.targets.get(f_ip, {})
                            storm_lines.append(f"  • {f_info.get('name', f_ip)} ({f_ip}) - 群組: {f_info.get('group', '預設')} / 樓層: {f_info.get('floor', '未指定')}")
                    if len(current_fail_nodes) > 30:
                        storm_lines.append(f"  ... 另有 {len(current_fail_nodes) - 30} 個設備同時中斷。")

                    storm_subject = f"🚨 [緊急彙整告警 #{storm_seq}] 廠區大範圍網路中斷通知 ({len(current_fail_nodes)} 個節點同時離線)"
                    storm_body = f"""系統偵測到全廠區或局部網段發生大範圍斷線事件，為避免造成信件轟炸，系統已自動啟用告警風暴抑制並彙整通報如下：

中斷發生時間: {now_str}
當前受影響節點總數: {len(current_fail_nodes)} 個
本次為第 {storm_seq} 次累進通報（若異常未解除，下次提醒間隔將拉長至 {next_storm_min} 分鐘，上限 60 分鐘）
測試發送網卡: {nic_name}
系統負責人: {tester}

【受影響之部分設備清單】:
{chr(10).join(storm_lines)}

==================================================
※ 系統已自動啟動「斷線告警熔斷與累進冷卻保護」，在此大範圍中斷恢復前，將暫停個別節點的重複告警郵件。
此信件由 企業級網路維運與自動化巡檢系統 自動發送。"""

                    alert_recipient = self.app_settings.get('alert_recipient', '').strip()
                    if alert_recipient:
                        self.root.after(0, lambda s=storm_subject, b=storm_body: self.dispatch_email(alert_recipient, s, b, auto_send=True))
                else:
                    self.monitor_logger.info(f"🛡️ [告警風暴累進冷卻中] 節點 {name} 處於大範圍斷線狀態 (已通報 {storm_seq} 次，目前間隔 {next_storm_min} 分鐘)，已合併抑制單機告警信。")
                return

            alert_dir = self.get_alert_logs_dir()
            safe_name = re.sub(r'[^\w\-]', '_', sanitize_hostname(name))
            alert_log_path = os.path.join(alert_dir, f"Alert_{safe_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log")
            with open(alert_log_path, 'w', encoding='utf-8') as f:
                f.write(f"=== 斷線排查報告: Hostname={sanitize_hostname(name)} (群組={group}, 樓層={floor}) ===\n")
                f.write(f"測試時間: {now_str}\n")
                f.write(f"測試網卡: {nic_name} (MAC: {nic_mac})\n")
                f.write(f"測試結果: FAIL (連續 Ping 測試失敗，經二次驗證確認真實離線)\n")
                f.write("-" * 50 + "\n[TraceRoute 路由追蹤診斷記錄 (IP 已隱蔽)]\n" + mask_ip_address_in_text(tracert_output))
                f.write("\n" + "-" * 50 + "\n[NSLookup DNS 檢測記錄 (IP 已隱蔽)]\n" + mask_ip_address_in_text(nslookup_output))
                
            if hasattr(self, 'scan_log_files'): self.root.after(0, self.scan_log_files)
            
            context = {
                'name': name,
                'group': group,
                'floor': floor,
                'time': now_str,
                'nic_name': nic_name,
                'tester': tester
            }
            subject, body = self.render_email_content('alert', context)
            backoff_note = f"\n\n[累進告警機制] 本次為第 {new_sent_count} 次連續告警；若問題尚未解決，下次提醒間隔將拉長至 {next_cooldown_min} 分鐘（每次 +5 分鐘，上限 60 分鐘，復原後自動歸零）。"
            body = body + backoff_note
            
            alert_recipient = self.app_settings.get('alert_recipient', '').strip()
            self.root.after(0, lambda s=subject, b=body, p=alert_log_path: self.dispatch_email(alert_recipient, s, b, p, auto_send=True))
        finally:
            with self.lock:
                self.analyzing_nodes.discard(ip)

    # ================= UI 配色與全新莫蘭迪暗黑風 Scrollbar 設定 =================
    def setup_theme(self):
        style = ttk.Style()
        style.theme_use("default")

        tab_pad = [10, 5] if getattr(self, 'is_compact', False) else [16, 8]
        btn_padding = [8, 4] if getattr(self, 'is_compact', False) else [12, 6]
        tree_row_height = 26 if getattr(self, 'is_compact', False) else 30

        style.configure("TNotebook", background=self.bg_color, borderwidth=0)
        style.configure("TNotebook.Tab", background="#1F2937", foreground="#9CA3AF", font=self.font_h2, padding=tab_pad)
        style.map("TNotebook.Tab", background=[("selected", self.panel_color)], foreground=[("selected", self.color_accent)])
        style.configure("NOC.TFrame", background=self.panel_color)
        
        style.configure("Vertical.TScrollbar",
                        background="#374151",
                        troughcolor="#111827",
                        borderwidth=0,
                        arrowcolor="#9CA3AF",
                        relief="flat")
        style.map("Vertical.TScrollbar",
                  background=[("active", "#4B5563"), ("pressed", "#38BDF8")],
                  arrowcolor=[("active", "#F3F4F6")])
                  
        style.configure("Horizontal.TScrollbar",
                        background="#374151",
                        troughcolor="#111827",
                        borderwidth=0,
                        arrowcolor="#9CA3AF",
                        relief="flat")
        style.map("Horizontal.TScrollbar",
                  background=[("active", "#4B5563"), ("pressed", "#38BDF8")])

        style.configure("Test.TButton", background=self.color_online, foreground="#FFFFFF", borderwidth=0, font=self.font_btn, padding=btn_padding)
        style.map("Test.TButton", background=[("active", "#218276")])
        style.configure("TestSub.TButton", background=self.color_online, foreground="#FFFFFF", borderwidth=0, font=self.font_btn, padding=btn_padding)
        style.map("TestSub.TButton", background=[("active", "#218276")])
        
        style.configure("Stop.TButton", background=self.color_offline, foreground="#FFFFFF", borderwidth=0, font=self.font_btn, padding=btn_padding)
        style.map("Stop.TButton", background=[("active", self.color_offline_active)])
        style.configure("StopSub.TButton", background=self.color_offline, foreground="#FFFFFF", borderwidth=0, font=self.font_btn, padding=btn_padding)
        style.map("StopSub.TButton", background=[("active", self.color_offline_active)])
        
        style.configure("Setting.TButton", background="#3B82F6", foreground="#FFFFFF", borderwidth=0, font=self.font_btn, padding=btn_padding)
        style.map("Setting.TButton", background=[("active", "#2563EB")])
        
        style.configure("Action.TButton", background=self.color_purple, foreground="#FFFFFF", borderwidth=0, font=self.font_btn, padding=btn_padding)
        style.map("Action.TButton", background=[("active", "#7C3AED")])
        
        style.configure("Log.TButton", background="#374151", foreground="#FFFFFF", borderwidth=0, font=self.font_btn, padding=btn_padding)
        style.map("Log.TButton", background=[("active", "#4B5563")])

        style.configure("NOC.Treeview", background="#1F2937", foreground="#F3F4F6", fieldbackground="#1F2937", rowheight=tree_row_height, font=self.font_code, borderwidth=0)
        style.configure("NOC.Treeview.Heading", background="#111827", foreground="#9CA3AF", font=self.font_h2, borderwidth=0)
        style.map("NOC.Treeview", background=[("selected", "#0284C7")])
        
        style.configure("NOC.Horizontal.TProgressbar", troughcolor="#111827", background="#38BDF8", borderwidth=0)

    def build_global_controls(self):
        pad_y = 4 if getattr(self, 'is_compact', False) else 8
        control_frame = tk.Frame(self.root, bg="#111827", pady=pad_y)
        control_frame.pack(fill="x", side="top")
        
        header_font_size = 13 if getattr(self, 'is_compact', False) else 15
        tk.Label(control_frame, text=" Enterprise NOC ", font=(self.font_family, header_font_size, "bold"), bg="#111827", fg=self.color_accent).pack(side="left", padx=(10, 6))
        
        group_monitor = tk.LabelFrame(control_frame, text=" 長時持續背景監控 ", bg="#111827", fg=self.color_accent, font=self.font_h3, bd=1)
        group_monitor.pack(side="left", padx=5, pady=1)
        
        ttk.Button(group_monitor, text="啟動持續監控", style="TestSub.TButton", command=self.cmd_start_auto).pack(side="left", padx=4, pady=2)
        ttk.Button(group_monitor, text="暫停持續監控", style="StopSub.TButton", command=self.cmd_stop_auto).pack(side="left", padx=4, pady=2)
        
        self.lbl_monitor_badge = tk.Label(group_monitor, text="狀態: 已就緒 (點擊啟動)", bg="#374151", fg="#F3F4F6", font=self.font_btn, padx=8, pady=2)
        self.lbl_monitor_badge.pack(side="left", padx=4)
        
        group_single = tk.LabelFrame(control_frame, text=" 單次獨立巡檢與報告 ", bg="#111827", fg=self.color_purple, font=self.font_h3, bd=1)
        group_single.pack(side="left", padx=5, pady=1)
        
        ttk.Button(group_single, text="執行全廠巡檢", style="Setting.TButton", command=self.cmd_check_now).pack(side="left", padx=4, pady=2)
        ttk.Button(group_single, text="寄送巡檢報告", style="Action.TButton", command=self.cmd_send_report).pack(side="left", padx=4, pady=2)
        
        ttk.Button(control_frame, text="離開系統", style="StopSub.TButton", command=self.root.quit).pack(side="right", padx=10)
        ttk.Button(control_frame, text="白話維運百科", style="Action.TButton", command=self.show_beginner_guide).pack(side="right", padx=4)

    def build_alert_banner(self):
        """建立頂部 Red Alert Header Banner (🚨 異常告警跑馬燈條)"""
        self.alert_banner_frame = tk.Frame(self.root, bg="#7F1D1D", pady=6, padx=15)
        self.lbl_alert_banner = tk.Label(
            self.alert_banner_frame,
            text="",
            font=(self.font_family, 11, "bold"),
            bg="#7F1D1D",
            fg="#FEF2F2"
        )
        self.lbl_alert_banner.pack(side="left", padx=5)
        
        self.btn_quick_filter_offline = tk.Button(
            self.alert_banner_frame,
            text="🔥 僅顯示斷線節點",
            font=(self.font_family, 10, "bold"),
            bg="#DC2626",
            fg="#FFFFFF",
            activebackground="#EF4444",
            activeforeground="#FFFFFF",
            relief="flat",
            cursor="hand2",
            command=self.toggle_offline_filter
        )
        self.btn_quick_filter_offline.pack(side="right", padx=10)

    def toggle_offline_filter(self):
        """快速切換僅顯示斷線節點"""
        self.show_only_offline = not self.show_only_offline
        if self.show_only_offline:
            self.btn_quick_filter_offline.config(text="🌐 顯示所有節點", bg="#991B1B")
        else:
            self.btn_quick_filter_offline.config(text="🔥 僅顯示斷線節點", bg="#DC2626")
        self.rebuild_tiles()

    def update_alert_banner(self):
        """即時更新 Red Alert Header Banner 狀態與斷線數量"""
        with self.lock:
            enabled_ips = [ip for ip, d in self.targets.items() if d.get('enabled', True)]
            offline_count = 0
            for ip in enabled_ips:
                st = self.current_status.get(ip, "未知")
                if st in ["斷線", "FAIL"]:
                    offline_count += 1

        if offline_count > 0:
            msg = f"🚨 警告：目前共有 {offline_count} 個網路節點連線中斷！"
            self.lbl_alert_banner.config(text=msg)
            if hasattr(self, 'alert_banner_frame') and not self.alert_banner_frame.winfo_viewable():
                self.alert_banner_frame.pack(fill="x", before=self.notebook, side="top", pady=(0, 2))
        else:
            if getattr(self, 'show_only_offline', False):
                self.show_only_offline = False
                if hasattr(self, 'btn_quick_filter_offline'):
                    self.btn_quick_filter_offline.config(text="🔥 僅顯示斷線節點", bg="#DC2626")
                self.rebuild_tiles()
            if hasattr(self, 'alert_banner_frame'):
                self.alert_banner_frame.pack_forget()

    def update_monitoring_status_badge(self, text, is_online=True):
        if hasattr(self, 'lbl_monitor_badge'):
            if is_online:
                self.lbl_monitor_badge.config(text=text, bg="#064E3B", fg="#A7F3D0")
            else:
                self.lbl_monitor_badge.config(text=text, bg="#374151", fg="#F3F4F6")

    # ================= 高質感 8 大精簡整合分頁配置 =================
    def build_main_tabs(self):
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=10)
        
        self.tab_dashboard = ttk.Frame(self.notebook, style="NOC.TFrame")
        self.tab_status = ttk.Frame(self.notebook, style="NOC.TFrame")
        self.tab_schedule = ttk.Frame(self.notebook, style="NOC.TFrame")
        self.tab_subnet = ttk.Frame(self.notebook, style="NOC.TFrame")
        self.tab_deep_diag = ttk.Frame(self.notebook, style="NOC.TFrame")
        self.tab_audit_log = ttk.Frame(self.notebook, style="NOC.TFrame")
        self.tab_check_detail = ttk.Frame(self.notebook, style="NOC.TFrame")
        self.tab_assets = ttk.Frame(self.notebook, style="NOC.TFrame")
        self.tab_platform = ttk.Frame(self.notebook, style="NOC.TFrame")
        
        self.notebook.add(self.tab_dashboard, text=" 監控儀表板 ")
        self.notebook.add(self.tab_status, text=" 服務連線狀態 ")
        self.notebook.add(self.tab_schedule, text=" 預約排程巡檢 ")
        self.notebook.add(self.tab_subnet, text=" 網段自動掃描 ")
        self.notebook.add(self.tab_deep_diag, text=" 單點診斷與萬用排查 ")
        self.notebook.add(self.tab_audit_log, text=" 巡檢報告與歷史 Log ")
        self.notebook.add(self.tab_check_detail, text=" 即時動態牆 ")
        self.notebook.add(self.tab_assets, text=" 節點與資產管理 ")
        self.notebook.add(self.tab_platform, text=" 平台與郵件範本設定 ")
        
        self.build_dashboard_tab()
        self.build_service_status_tab()
        self.build_schedule_tab()
        self.build_subnet_tab()
        self.build_deep_diag_tab()
        self.build_audit_log_tab()
        self.build_check_detail_tab()
        self.build_assets_tab()
        self.build_platform_tab()

        self.update_monitoring_status_badge("狀態: 已就緒 (點擊啟動)", is_online=False)
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)
        self.root.after(20, self._initial_ui_load)

    def _is_tab_visible(self, tab_widget):
        """檢查指定分頁是否為目前前景顯示分頁"""
        try:
            if not hasattr(self, 'notebook') or not self.notebook.winfo_exists():
                return False
            current_tab = self.notebook.select()
            return str(current_tab) == str(tab_widget)
        except Exception:
            return False

    def _on_tab_changed(self, event=None):
        """分頁切換時才按需渲染髒分頁 (Lazy Rendering)，徹底消除隱藏分頁重繪造成的卡頓"""
        try:
            current_tab = self.notebook.select()
            if str(current_tab) == str(self.tab_dashboard):
                if self._dirty_tabs.get('dashboard', False):
                    self.update_dashboard(force=True)
            elif str(current_tab) == str(self.tab_status):
                if self._dirty_tabs.get('status', False):
                    self.rebuild_tiles(force=True)
                else:
                    self.update_tiles_color()
                    self.update_charts(force=True)
            elif str(current_tab) == str(self.tab_check_detail):
                if self._dirty_tabs.get('check_detail', False):
                    self.rebuild_check_detail_terminals(force=True)
            elif str(current_tab) == str(self.tab_assets):
                if self._dirty_tabs.get('groups', False):
                    self.refresh_group_mgr_treeview(force=True)
        except Exception:
            pass

    def _initial_ui_load(self):
        """非同步延遲載入 heavy UI 元件與 Matplotlib 繪圖 Canvas，避免啟動時主線程阻塞導致 Windows (沒有回應) 假死"""
        self.update_group_filter_options()
        self.update_tree_structure()
        # 啟動時只初始化可見分頁，隱藏分頁 (如 770 個動態牆元件) 改為切換分頁時按需載入
        self._dirty_tabs['status'] = True
        self._dirty_tabs['check_detail'] = True
        self._dirty_tabs['groups'] = True
        self._init_matplotlib_canvases()
        self.update_dashboard(force=True)

    def _init_matplotlib_canvases(self):
        """延遲初始化 Matplotlib FigureCanvasTkAgg 與繪圖，確保 UI 視窗秒級呈現後再繪製圖表"""
        if getattr(self, 'canvas_pie', None) is None and hasattr(self, 'pie_frame'):
            self.fig_pie = Figure(figsize=(4, 3), dpi=100, facecolor=self.panel_color)
            self.ax_pie = self.fig_pie.add_subplot(111)
            self.canvas_pie = FigureCanvasTkAgg(self.fig_pie, master=self.pie_frame)
            self.canvas_pie.get_tk_widget().pack(fill="both", expand=True, padx=10, pady=10)

        if getattr(self, 'canvas', None) is None and hasattr(self, 'chart_frame'):
            self.fig = Figure(figsize=(10, 4), dpi=100, facecolor=self.panel_color)
            self.canvas = FigureCanvasTkAgg(self.fig, master=self.chart_frame)
            self.canvas.get_tk_widget().pack(fill="both", expand=True)

        self.update_dashboard()
        self.update_charts()

    def add_help_btn(self, parent, section):
        ttk.Button(parent, text="本頁詳細說明", style="Setting.TButton", command=lambda: self.show_tutorial(section)).pack(side="right", padx=10, pady=5)

    # ================= 實作：Dashboard 戰情儀表板 =================
    def build_dashboard_tab(self):
        top_frame = tk.Frame(self.tab_dashboard, bg=self.panel_color)
        top_frame.pack(fill="x", padx=10, pady=5)
        
        tk.Label(top_frame, text="全廠區網路健康指標總覽", font=self.font_h1, bg=self.panel_color, fg=self.text_primary).pack(side="left", padx=10)
        self.add_help_btn(top_frame, "Dashboard")
        
        cards_frame = tk.Frame(self.tab_dashboard, bg=self.panel_color)
        cards_frame.pack(fill="x", padx=20, pady=(0, 15))
        
        def make_card(parent, title, bg_color):
            frame = tk.Frame(parent, bg=bg_color, bd=0)
            tk.Label(frame, text=title, bg=bg_color, fg="#F3F4F6", font=self.font_h2).pack(pady=(12, 0))
            lbl_val = tk.Label(frame, text="0", bg=bg_color, fg="#FFFFFF", font=("Consolas", 42, "bold"))
            lbl_val.pack(pady=(0, 12))
            return frame, lbl_val
            
        for i in range(4): cards_frame.columnconfigure(i, weight=1)
        self.c_total, self.lbl_d_total = make_card(cards_frame, "監控中節點", "#1E3A8A")
        self.c_total.grid(row=0, column=0, padx=8, sticky="nsew")
        self.c_normal, self.lbl_d_normal = make_card(cards_frame, "PASS (正常在線)", self.color_online)
        self.c_normal.grid(row=0, column=1, padx=8, sticky="nsew")
        self.c_warn, self.lbl_d_warn = make_card(cards_frame, "高延遲警告", self.color_warning)
        self.c_warn.grid(row=0, column=2, padx=8, sticky="nsew")
        self.c_offline, self.lbl_d_offline = make_card(cards_frame, "FAIL (斷線離線)", self.color_offline)
        self.c_offline.grid(row=0, column=3, padx=8, sticky="nsew")

        middle_frame = tk.Frame(self.tab_dashboard, bg=self.panel_color)
        middle_frame.pack(fill="both", expand=True, padx=20, pady=10)
        middle_frame.columnconfigure(0, weight=1)
        middle_frame.columnconfigure(1, weight=1)

        summary_frame = tk.LabelFrame(middle_frame, text=" 系統維運運作摘要 ", bg=self.panel_color, fg=self.color_accent, font=self.font_h1)
        summary_frame.grid(row=0, column=0, sticky="nsew", padx=10)
        self.lbl_dash_info = tk.Label(summary_frame, text="等待數據載入...", bg=self.panel_color, fg=self.text_muted, font=self.font_h2, justify="left")
        self.lbl_dash_info.pack(anchor="w", padx=25, pady=25)
        
        pie_frame = tk.LabelFrame(middle_frame, text=" 設備健康度比例 (Doughnut Chart) ", bg=self.panel_color, fg=self.color_accent, font=self.font_h1)
        pie_frame.grid(row=0, column=1, sticky="nsew", padx=10)
        self.pie_frame = pie_frame
        self.fig_pie = None
        self.ax_pie = None
        self.canvas_pie = None

    def update_dashboard(self, force=False):
        if not force and hasattr(self, 'tab_dashboard') and not self._is_tab_visible(self.tab_dashboard):
            self._dirty_tabs['dashboard'] = True
            return
        self._dirty_tabs['dashboard'] = False
        with self.lock:
            enabled_ips = [ip for ip, d in self.targets.items() if d['enabled']]
            total = len(enabled_ips)
            offline, warn, normal = 0, 0, 0
            threshold = self.app_settings.get('tracert_threshold', 60)
            
            for ip in enabled_ips:
                status = self.current_status.get(ip, "未知")
                if status in ["斷線", "FAIL"]: offline += 1
                elif status in ["正常", "PASS"]:
                    lat = self.history[ip]["latencies"][-1] if (ip in self.history and self.history[ip]["latencies"]) else 0
                    if lat > threshold: warn += 1
                    else: normal += 1
                    
            total_sent = self.total_pings_sent
            total_failed = self.total_pings_failed
            suppressed = self.suppressed_false_alarms
            is_monitoring = self.monitoring

        self.lbl_d_total.config(text=str(total))
        self.lbl_d_normal.config(text=str(normal))
        self.lbl_d_warn.config(text=str(warn))
        self.lbl_d_offline.config(text=str(offline))
        self.update_alert_banner()
        self.update_fault_audit_table()
        
        health_score = round((normal / total * 100), 1) if total > 0 else 100
        nic_name = self.app_settings.get('selected_nic_name', '預設網卡')
        nic_mac = self.app_settings.get('selected_nic_mac', '未知')
        
        uptime = datetime.now() - self.start_time
        hours, remainder = divmod(int(uptime.total_seconds()), 3600)
        minutes, seconds = divmod(remainder, 60)
        uptime_str = f"{hours:02d}小時 {minutes:02d}分 {seconds:02d}秒"
        
        info_text = f"▶ 監控狀態: {'持續輪詢中' if is_monitoring else '系統就緒 (已手動暫停)'}\n\n"
        info_text += f"▶ 系統持續運作時間: {uptime_str}\n\n"
        info_text += f"▶ 系統健康度指數: {health_score} %\n\n"
        info_text += f"▶ 累計測試封包: 成功 {total_sent - total_failed} 次 | 失敗 {total_failed} 次\n\n"
        info_text += f"▶ 防假告警抑制: 成功自動攔截 {suppressed} 次網路瞬斷！\n\n"
        info_text += f"▶ 輪詢設定: 每 {self.scan_interval} 秒輪詢 | Ping次數: {self.app_settings.get('ping_count', 1)}次 | 併發Thread: {self.app_settings.get('max_workers', 10)}\n\n"
        info_text += f"▶ 目前測試網卡: {nic_name} (MAC: {nic_mac})\n\n"
        info_text += f"▶ 最後更新時間: {time.strftime('%Y-%m-%d %H:%M:%S')}"
        self.lbl_dash_info.config(text=info_text)
        
        if getattr(self, 'canvas_pie', None) is not None and getattr(self, 'ax_pie', None) is not None:
            self.ax_pie.clear()
            if total == 0:
                self.ax_pie.pie([1], labels=["無啟用節點"], colors=["#374151"], textprops={'color': "w", 'fontsize': 11})
            else:
                sizes, labels, colors = [], [], []
                if normal > 0: sizes.append(normal); labels.append(f'PASS ({normal})'); colors.append(self.color_online)
                if warn > 0: sizes.append(warn); labels.append(f'高延遲 ({warn})'); colors.append(self.color_warning)
                if offline > 0: sizes.append(offline); labels.append(f'FAIL ({offline})'); colors.append(self.color_offline)
                
                if not sizes: self.ax_pie.pie([1], labels=["等待檢測..."], colors=["#374151"], textprops={'color': "w", 'fontsize': 11})
                else: 
                    self.ax_pie.pie(sizes, labels=labels, colors=colors, autopct='%1.1f%%', startangle=90, 
                                    pctdistance=0.75, wedgeprops=dict(width=0.4, edgecolor=self.panel_color),
                                    textprops={'color': "w", 'fontsize': 11})
            self.canvas_pie.draw()

    # ================= 實作：預約排程巡檢 (支援循環週期 Once, Daily, Weekly, Monthly) =================
    def auto_load_scheduled_tasks(self):
        if os.path.exists(self.scheduled_tasks_file):
            try:
                with open(self.scheduled_tasks_file, 'r', encoding='utf-8') as f:
                    self.scheduled_tasks = yaml.safe_load(f) or []
            except Exception as e:
                logging.error(f"載入預約排程失敗: {e}")
                self.scheduled_tasks = []
        else:
            self.scheduled_tasks = []

    def save_scheduled_tasks(self):
        try:
            with open(self.scheduled_tasks_file, 'w', encoding='utf-8') as f:
                yaml.dump(self.scheduled_tasks, f, allow_unicode=True, default_flow_style=False)
        except Exception as e:
            logging.error(f"儲存預約排程失敗: {e}")

    def build_schedule_tab(self):
        top_ctrl = tk.Frame(self.tab_schedule, bg=self.panel_color)
        top_ctrl.pack(fill="x", padx=10, pady=4)
        
        tk.Label(top_ctrl, text="預約排程巡檢與多時間點自動化測試", font=self.font_h1, bg=self.panel_color, fg=self.text_primary).pack(side="left", padx=10)
        self.add_help_btn(top_ctrl, "Schedule")

        form_frame = tk.LabelFrame(self.tab_schedule, text=" ➕ 新增預約排程任務 ", bg=self.panel_color, fg=self.color_accent, font=self.font_h1, padx=12, pady=6)
        form_frame.pack(fill="x", padx=10, pady=4)

        row1 = tk.Frame(form_frame, bg=self.panel_color)
        row1.pack(fill="x", pady=2)
        
        tk.Label(row1, text="1. 指定測試日期 (YYYY-MM-DD):", font=self.font_h2, bg=self.panel_color, fg=self.text_primary).pack(side="left", padx=5)
        self.ent_sched_date = tk.Entry(row1, font=self.font_code, bg="#1F2937", fg="white", relief="flat", width=13)
        self.ent_sched_date.pack(side="left", padx=5, ipady=3)
        self.ent_sched_date.insert(0, datetime.now().strftime('%Y-%m-%d'))

        def set_date_offset(days):
            target_date = (datetime.now() + timedelta(days=days)).strftime('%Y-%m-%d')
            self.ent_sched_date.delete(0, tk.END)
            self.ent_sched_date.insert(0, target_date)

        ttk.Button(row1, text="今天", style="Log.TButton", command=lambda: set_date_offset(0)).pack(side="left", padx=2)
        ttk.Button(row1, text="明天", style="Log.TButton", command=lambda: set_date_offset(1)).pack(side="left", padx=2)
        ttk.Button(row1, text="+2天", style="Log.TButton", command=lambda: set_date_offset(2)).pack(side="left", padx=2)
        ttk.Button(row1, text="+7天", style="Log.TButton", command=lambda: set_date_offset(7)).pack(side="left", padx=2)

        tk.Label(row1, text="  循環週期 (Cycle):", font=self.font_h2, bg=self.panel_color, fg=self.color_accent).pack(side="left", padx=(15, 5))
        self.combo_sched_cycle = ttk.Combobox(row1, values=["單次執行 (Once)", "每日 (Daily)", "每週 (Weekly)", "每月 (Monthly)"], font=self.font_h2, width=16, state="readonly")
        self.combo_sched_cycle.pack(side="left", padx=5)
        self.combo_sched_cycle.set("每日 (Daily)")

        row2 = tk.Frame(form_frame, bg=self.panel_color)
        row2.pack(fill="x", pady=2)

        tk.Label(row2, text="2. 預約時間點 (逗號隔開, 如 09:00, 10:00, 11:00):", font=self.font_h2, bg=self.panel_color, fg=self.text_primary).pack(side="left", padx=5)
        self.ent_sched_times = tk.Entry(row2, font=self.font_code, bg="#1F2937", fg="white", relief="flat", width=36)
        self.ent_sched_times.pack(side="left", padx=5, ipady=3)
        self.ent_sched_times.insert(0, "09:00, 10:00, 11:00, 13:00, 14:00, 17:00")

        def set_times_preset(preset_str):
            self.ent_sched_times.delete(0, tk.END)
            self.ent_sched_times.insert(0, preset_str)

        ttk.Button(row2, text="工作日時段", style="Log.TButton", command=lambda: set_times_preset("09:00, 10:00, 11:00, 13:00, 14:00, 17:00")).pack(side="left", padx=3)
        ttk.Button(row2, text="雙數點整點", style="Log.TButton", command=lambda: set_times_preset("08:00, 10:00, 12:00, 14:00, 16:00, 18:00")).pack(side="left", padx=3)

        row3 = tk.Frame(form_frame, bg=self.panel_color)
        row3.pack(fill="x", pady=2)

        tk.Label(row3, text="3. 測試目標 IP (預設帶入所有啟用節點):", font=self.font_h2, bg=self.panel_color, fg=self.text_primary).pack(side="left", padx=5)
        self.ent_sched_custom_ips = tk.Entry(row3, font=self.font_code, bg="#1F2937", fg="white", relief="flat", width=35)
        self.ent_sched_custom_ips.pack(side="left", padx=5, ipady=3)

        ttk.Button(row3, text="帶入所有啟用節點", style="Log.TButton", command=self.preset_sched_fill_all_ips).pack(side="left", padx=3)
        ttk.Button(row3, text="帶入 PASS 在線節點", style="Log.TButton", command=self.preset_sched_fill_online_ips).pack(side="left", padx=3)

        btn_bar = tk.Frame(form_frame, bg=self.panel_color)
        btn_bar.pack(fill="x", pady=(4, 2))

        ttk.Button(btn_bar, text=" ➕ 建立排程任務 ", style="TestSub.TButton", command=self.cmd_add_schedule_job).pack(side="left", padx=5)

        table_frame = tk.LabelFrame(self.tab_schedule, text=" 📋 已登記的預約排程任務清單 ", bg=self.panel_color, fg=self.color_accent, font=self.font_h1, padx=10, pady=5)
        table_frame.pack(fill="both", expand=True, padx=10, pady=4)

        ctrl_bar = tk.Frame(table_frame, bg=self.panel_color)
        ctrl_bar.pack(fill="x", pady=4)

        ttk.Button(ctrl_bar, text="🗑️ 刪除選取排程", style="StopSub.TButton", command=self.cmd_delete_schedule_job).pack(side="left", padx=4)
        ttk.Button(ctrl_bar, text="⚡ 立即手動測試所選任務", style="Setting.TButton", command=self.cmd_run_schedule_now).pack(side="left", padx=4)
        ttk.Button(ctrl_bar, text="🔄 啟用/停用切換", style="Log.TButton", command=self.cmd_toggle_schedule_enabled).pack(side="left", padx=4)
        ttk.Button(ctrl_bar, text="🧹 清除已完成排程", style="Log.TButton", command=self.cmd_clean_finished_schedules).pack(side="left", padx=4)

        tree_container = tk.Frame(table_frame, bg=self.panel_color)
        tree_container.pack(fill="both", expand=True, pady=4)

        cols = ("id", "date", "cycle", "times", "target_count", "targets_preview", "status", "last_run")
        self.tree_sched = ttk.Treeview(tree_container, columns=cols, show="headings", style="NOC.Treeview")
        
        self.tree_sched.heading("id", text="任務 ID")
        self.tree_sched.heading("date", text="預約日期")
        self.tree_sched.heading("cycle", text="循環週期")
        self.tree_sched.heading("times", text="時間點列表")
        self.tree_sched.heading("target_count", text="目標數")
        self.tree_sched.heading("targets_preview", text="目標節點預覽")
        self.tree_sched.heading("status", text="狀態")
        self.tree_sched.heading("last_run", text="上次/最新執行時間")

        self.tree_sched.column("id", width=150, anchor="center")
        self.tree_sched.column("date", width=100, anchor="center")
        self.tree_sched.column("cycle", width=110, anchor="center")
        self.tree_sched.column("times", width=220, anchor="w")
        self.tree_sched.column("target_count", width=70, anchor="center")
        self.tree_sched.column("targets_preview", width=200, anchor="w")
        self.tree_sched.column("status", width=130, anchor="center")
        self.tree_sched.column("last_run", width=160, anchor="center")

        sched_scroll = ttk.Scrollbar(tree_container, orient="vertical", command=self.tree_sched.yview)
        self.tree_sched.configure(yscrollcommand=sched_scroll.set)
        sched_scroll.pack(side="right", fill="y")
        self.tree_sched.pack(side="left", fill="both", expand=True)

        console_frame = tk.LabelFrame(self.tab_schedule, text=" 📟 排程背景自動觸發即時日誌 (Live Console) ", bg=self.panel_color, fg=self.color_accent, font=self.font_h1, padx=10, pady=5)
        console_frame.pack(fill="x", padx=10, pady=4)

        self.txt_sched_log = tk.Text(console_frame, bg="#0F172A", fg="#F3F4F6", font=self.font_code, borderwidth=0, wrap="word")
        c_scroll = ttk.Scrollbar(console_frame, command=self.txt_sched_log.yview)
        self.txt_sched_log.config(yscrollcommand=c_scroll.set)
        c_scroll.pack(side="right", fill="y")
        self.txt_sched_log.pack(side="left", fill="both", expand=True)

        self.refresh_schedule_treeview()

    def preset_sched_fill_all_ips(self):
        with self.lock:
            ips = [ip for ip, d in self.targets.items() if d.get('enabled', True)]
        self.ent_sched_custom_ips.delete(0, tk.END)
        self.ent_sched_custom_ips.insert(0, ", ".join(ips))

    def preset_sched_fill_online_ips(self):
        with self.lock:
            ips = [ip for ip, st in self.current_status.items() if st in ["正常", "PASS"]]
        self.ent_sched_custom_ips.delete(0, tk.END)
        self.ent_sched_custom_ips.insert(0, ", ".join(ips))

    def cmd_add_schedule_job(self):
        date_str = self.ent_sched_date.get().strip()
        cycle_str = self.combo_sched_cycle.get().strip() or "每日 (Daily)"
        times_raw = self.ent_sched_times.get().strip()
        ips_raw = self.ent_sched_custom_ips.get().strip()

        try:
            datetime.strptime(date_str, "%Y-%m-%d")
        except ValueError:
            messagebox.showwarning("格式錯誤", "日期格式不正確，請使用 YYYY-MM-DD 格式！")
            return

        if not times_raw:
            messagebox.showwarning("欄位為空", "請至少指定一個預約時間點！")
            return

        times_list = []
        for t in times_raw.split(','):
            t_clean = t.strip()
            if not t_clean: continue
            try:
                datetime.strptime(t_clean, "%H:%M")
                times_list.append(t_clean)
            except ValueError:
                messagebox.showwarning("格式錯誤", f"時間點 '{t_clean}' 格式不正確，請使用 HH:MM 格式！")
                return

        if not times_list:
            messagebox.showwarning("欄位為空", "請輸入有效的時間點列表！")
            return

        ips_list = []
        if ips_raw:
            for ip in re.split(r'[,;\s]+', ips_raw):
                ip_clean = ip.strip()
                if ip_clean: ips_list.append(ip_clean)

        if not ips_list:
            with self.lock:
                ips_list = [ip for ip, d in self.targets.items() if d.get('enabled', True)]

        if not ips_list:
            messagebox.showwarning("欄位為空", "目前無任何測試目標 IP，請輸入或啟用資產節點！")
            return

        job_id = f"SCHED-{datetime.now().strftime('%Y%m%d%H%M%S')}"
        new_job = {
            "id": job_id,
            "date": date_str,
            "cycle": cycle_str,
            "times": times_list,
            "targets": ips_list,
            "enabled": True,
            "status": "預約等待中",
            "last_run": "無",
            "created_at": datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }

        self.scheduled_tasks.append(new_job)
        self.save_scheduled_tasks()
        self.refresh_schedule_treeview()
        self.append_schedule_log(f"➕ [系統] 成功建立排程 [{job_id}] | 週期: {cycle_str} | 日期: {date_str} | 時間: {', '.join(times_list)}")
        messagebox.showinfo("排程建立成功", f"成功建立排程 [{job_id}]！\n週期: {cycle_str}\n預約日期: {date_str}\n時間點: {', '.join(times_list)}\n測試目標數: {len(ips_list)}")

    def refresh_schedule_treeview(self):
        if not hasattr(self, 'tree_sched'): return
        for item in self.tree_sched.get_children():
            self.tree_sched.delete(item)

        for job in self.scheduled_tasks:
            job_id = job.get('id', '')
            date_str = job.get('date', '')
            cycle_str = job.get('cycle', '單次執行 (Once)')
            times_str = ", ".join(job.get('times', []))
            targets = job.get('targets', [])
            count_str = str(len(targets))
            
            hostnames = [self.targets.get(ip, {}).get('name', ip) for ip in targets[:3]]
            prev_str = ", ".join(hostnames) + ("..." if len(targets) > 3 else "")
            status = job.get('status', '等待中')
            if not job.get('enabled', True):
                status = "已停用 (Pause)"
            last_run = job.get('last_run', '無')

            self.tree_sched.insert("", tk.END, iid=job_id, values=(job_id, date_str, cycle_str, times_str, count_str, prev_str, status, last_run))

    def cmd_delete_schedule_job(self):
        selected = self.tree_sched.selection()
        if not selected:
            messagebox.showwarning("未選擇", "請先點選欲刪除的排程任務！")
            return
        
        job_id = selected[0]
        self.scheduled_tasks = [j for j in self.scheduled_tasks if j.get('id') != job_id]
        self.save_scheduled_tasks()
        self.refresh_schedule_treeview()
        self.append_schedule_log(f"🗑️ [系統] 已刪除排程任務 [{job_id}]")

    def cmd_toggle_schedule_enabled(self):
        selected = self.tree_sched.selection()
        if not selected:
            messagebox.showwarning("未選擇", "請先點選欲切換的排程任務！")
            return
        
        job_id = selected[0]
        for j in self.scheduled_tasks:
            if j.get('id') == job_id:
                j['enabled'] = not j.get('enabled', True)
                st_str = "啟用" if j['enabled'] else "停用"
                self.append_schedule_log(f"🔄 [系統] 排程任務 [{job_id}] 狀態已切換為: {st_str}")
                break
        self.save_scheduled_tasks()
        self.refresh_schedule_treeview()

    def cmd_clean_finished_schedules(self):
        self.scheduled_tasks = [j for j in self.scheduled_tasks if j.get('status') != "已全數完成"]
        self.save_scheduled_tasks()
        self.refresh_schedule_treeview()
        self.append_schedule_log("🧹 [系統] 已清理所有已全數完成的歷史排程任務。")

    def cmd_run_schedule_now(self):
        selected = self.tree_sched.selection()
        if not selected:
            messagebox.showwarning("未選擇", "請先點選欲執行的排程任務！")
            return
        
        job_id = selected[0]
        target_job = None
        for j in self.scheduled_tasks:
            if j.get('id') == job_id:
                target_job = j
                break

        if target_job:
            messagebox.showinfo("手動觸發", f"即將手動執行排程 [{job_id}]...")
            now_time = datetime.now().strftime('%H:%M')
            threading.Thread(target=self.execute_scheduled_job, args=(target_job, f"{now_time}(手動)"), daemon=True).start()

    def append_schedule_log(self, msg):
        if hasattr(self, 'txt_sched_log'):
            def update():
                self.txt_sched_log.insert(tk.END, msg + "\n")
                self.txt_sched_log.see(tk.END)
            self.root.after(0, update)

    def start_schedule_checker(self):
        def loop():
            while True:
                try:
                    self.check_and_trigger_scheduled_tasks()
                except Exception as e:
                    logging.error(f"排程背景檢查發生例外: {e}")
                time.sleep(10)
        threading.Thread(target=loop, daemon=True).start()

    def check_and_trigger_scheduled_tasks(self):
        now = datetime.now()
        today_str = now.strftime('%Y-%m-%d')
        time_str = now.strftime('%H:%M')
        weekday_idx = now.weekday()
        day_of_month = now.day

        # Prune slots older than 7 days
        cutoff_date_str = (now - timedelta(days=7)).strftime('%Y-%m-%d')
        with self.lock:
            slots_to_remove = {slot for slot in self.executed_slots if isinstance(slot, tuple) and len(slot) >= 2 and str(slot[1]) < cutoff_date_str}
            self.executed_slots -= slots_to_remove
            tasks_copy = list(self.scheduled_tasks)

        import calendar
        _, last_day_of_month = calendar.monthrange(now.year, now.month)

        for task in tasks_copy:
            if not task.get('enabled', True):
                continue

            task_date_str = str(task.get('date', '')).strip()
            cycle_raw = str(task.get('cycle', '單次執行 (Once)')).lower()
            times_list = task.get('times', [])
            if isinstance(times_list, str):
                times_list = [t.strip() for t in times_list.split(',') if t.strip()]

            should_trigger = False
            
            try:
                task_date_obj = datetime.strptime(task_date_str, "%Y-%m-%d")
            except Exception:
                task_date_obj = now

            if time_str in times_list:
                if "once" in cycle_raw or "單次" in cycle_raw:
                    if task_date_str == today_str:
                        should_trigger = True
                elif "daily" in cycle_raw or "每日" in cycle_raw:
                    if now >= task_date_obj.replace(hour=0, minute=0, second=0):
                        should_trigger = True
                elif "weekly" in cycle_raw or "每週" in cycle_raw:
                    if now >= task_date_obj.replace(hour=0, minute=0, second=0) and weekday_idx == task_date_obj.weekday():
                        should_trigger = True
                elif "monthly" in cycle_raw or "每月" in cycle_raw:
                    expected_day = last_day_of_month if task_date_obj.day > last_day_of_month else task_date_obj.day
                    if now >= task_date_obj.replace(hour=0, minute=0, second=0) and day_of_month == expected_day:
                        should_trigger = True

            if should_trigger:
                slot_key = (task['id'], today_str, time_str)
                with self.lock:
                    already_executed = slot_key in self.executed_slots
                    if not already_executed:
                        self.executed_slots.add(slot_key)

                if not already_executed:
                    threading.Thread(target=self.execute_scheduled_job, args=(task, time_str), daemon=True).start()

    def execute_scheduled_job(self, task, trigger_time):
        now_dt = datetime.now()
        now_str = now_dt.strftime('%Y-%m-%d %H:%M:%S')
        targets = task.get('targets', [])
        task_id = task.get('id', 'SCHED-JOB')
        cycle = task.get('cycle', '單次執行 (Once)')

        log_msg = f"⏰ [{now_str}] 觸發預約排程 [{task_id}] (週期: {cycle} | 時段: {trigger_time}) - 開始對 {len(targets)} 個目標進行巡檢..."
        self.append_schedule_log(log_msg)
        self.monitor_logger.info(log_msg)

        csv_rows = []
        pass_count = 0
        warn_count = 0
        fail_count = 0
        threshold = self.app_settings.get('tracert_threshold', 60)

        ping_c = self.app_settings.get('ping_count', 1)
        with self.lock:
            targets_snapshot = dict(self.targets)

        for ip in targets:
            ip = str(ip).strip()
            if not ip: continue
            t_data = targets_snapshot.get(ip, {})
            name = t_data.get('name', ip)
            group = t_data.get('group', '預設群組')
            floor = t_data.get('floor', '未指定')

            lat = self.get_latency_via_ping(ip, count=ping_c)
            if lat is not None:
                if lat > threshold:
                    warn_count += 1
                else:
                    pass_count += 1
                status_str = "PASS"
                lat_str = f"{lat}"
            else:
                fail_count += 1
                status_str = "FAIL"
                lat_str = "Timeout"
            
            csv_rows.append([sanitize_hostname(name), group, floor, status_str, lat_str, now_str])
            time.sleep(0.05)

        reports_dir = self.get_reports_dir()
        csv_file = os.path.join(reports_dir, f"ScheduleTest_{task_id}_{now_dt.strftime('%Y%m%d_%H%M%S')}.csv")
        try:
            with open(csv_file, 'w', newline='', encoding='utf-8-sig') as f:
                writer = csv.writer(f)
                writer.writerow([f"=== 預約排程巡檢 CSV 戰情報告 ({task_id}) - IP 已隱蔽 ==="])
                writer.writerow(["預約日期", task.get('date'), "循環週期", cycle, "觸發時段", trigger_time])
                writer.writerow(["實際執行時間", now_str])
                writer.writerow(["測試總數", len(targets), "PASS 正常", pass_count, "高延遲警告", warn_count, "FAIL 失敗", fail_count])
                writer.writerow([])
                writer.writerow(["設備名稱(Hostname)", "資產群組", "樓層標籤", "測試結果", "回應延遲(ms)", "測試時間"])
                for r in csv_rows:
                    writer.writerow(r)
                f.flush()
                try: os.fsync(f.fileno())
                except: pass
        except Exception as e:
            logging.error(f"寫入排程 CSV 日誌失敗: {e}")

        summary_msg = f"✅ [{now_dt.strftime('%H:%M:%S')}] 排程 [{task_id}] 執行完畢！ 正常: {pass_count} | 警告: {warn_count} | 失敗: {fail_count}"
        self.append_schedule_log(summary_msg)

        report_recipient = self.app_settings.get('report_recipient', '').strip()
        if report_recipient:
            tester = self.app_settings.get('tester_name', '預約排程系統')
            context = {
                'tester': tester,
                'time': f"{task.get('date')} {trigger_time}",
                'total_count': len(targets),
                'normal_count': pass_count,
                'warn_count': warn_count,
                'offline_count': fail_count,
                'nic_name': self.app_settings.get('selected_nic_name', '預設網卡'),
                'nic_mac': self.app_settings.get('selected_nic_mac', '未知')
            }
            subject, body = self.render_email_content('report', context)
            self.root.after(0, lambda: self.dispatch_email(report_recipient, subject, body, csv_file, auto_send=True, is_report=True))

        task['last_run'] = f"{now_dt.strftime('%m-%d %H:%M')} ({trigger_time})"

        cycle_raw = str(cycle).lower()
        if "once" in cycle_raw or "單次" in cycle_raw:
            today_str = now_dt.strftime('%Y-%m-%d')
            times_list = task.get('times', [])
            if isinstance(times_list, str):
                times_list = [t.strip() for t in times_list.split(',') if t.strip()]

            all_done = True
            for t_slot in times_list:
                if (task['id'], today_str, t_slot) not in self.executed_slots:
                    all_done = False
                    break

            if all_done:
                task['status'] = "已全數完成"
            else:
                task['status'] = f"執行中 (最新: {trigger_time})"
        else:
            task['status'] = f"{cycle}持續循環中 (最新: {trigger_time})"

        self.save_scheduled_tasks()
        self.root.after(0, self.refresh_schedule_treeview)
        if hasattr(self, 'scan_log_files'): self.root.after(0, self.scan_log_files)

    # ================= 實作：Service Status 服務連線狀態 =================
    def build_service_status_tab(self):
        top_ctrl = tk.Frame(self.tab_status, bg=self.panel_color)
        top_ctrl.pack(fill="x")
        self.add_help_btn(top_ctrl, "Service Status")
        
        filter_bar = tk.Frame(self.tab_status, bg=self.panel_color)
        filter_bar.pack(fill="x", padx=15, pady=5)
        
        tk.Label(filter_bar, text="關鍵字搜尋 (名稱/群組/樓層):", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=5)
        self.var_search_filter = tk.StringVar()
        self.var_search_filter.trace_add("write", self.on_search_filter_changed)
        tk.Entry(filter_bar, textvariable=self.var_search_filter, bg="#1F2937", fg="white", font=self.font_code, width=20, relief="flat").pack(side="left", padx=5, ipady=3)
        
        tk.Label(filter_bar, text=" 方塊欄數:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=(15, 5))
        self.var_tiles_cols = tk.StringVar(value="一列 4 格 (超寬)")
        self.combo_tiles_cols = ttk.Combobox(filter_bar, textvariable=self.var_tiles_cols, values=["一列 4 格 (超寬)", "一列 6 格 (寬檔)", "一列 8 格 (標準)", "一列 12 格 (精簡)"], width=13, state="readonly", font=self.font_h2)
        self.combo_tiles_cols.pack(side="left", padx=5)
        self.combo_tiles_cols.bind("<<ComboboxSelected>>", lambda e: self.rebuild_tiles())

        tk.Label(filter_bar, text=" 檢視模式:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=(15, 5))
        self.var_view_mode = tk.StringVar(value="自動偵測 (Auto)")
        self.combo_view_mode = ttk.Combobox(filter_bar, textvariable=self.var_view_mode, values=["自動偵測 (Auto)", "圖形卡片 (Tiles)", "高效表格 (Treeview)"], width=14, state="readonly", font=self.font_h2)
        self.combo_view_mode.pack(side="left", padx=5)
        self.combo_view_mode.bind("<<ComboboxSelected>>", lambda e: self.rebuild_tiles())

        ttk.Button(filter_bar, text="清除搜尋與過濾", style="Log.TButton", command=self.reset_status_filters).pack(side="left", padx=10)

        top_container = tk.Frame(self.tab_status, bg=self.panel_color)
        top_container.pack(fill="x", padx=10, pady=(0, 10))

        # Tiles Canvas View
        self.tiles_canvas_frame = tk.Frame(top_container, bg=self.panel_color)
        self.tiles_canvas = tk.Canvas(self.tiles_canvas_frame, bg=self.panel_color, highlightthickness=0, height=240)
        self.tiles_scrollbar = ttk.Scrollbar(self.tiles_canvas_frame, orient="vertical", command=self.tiles_canvas.yview)
        self.tiles_frame = tk.Frame(self.tiles_canvas, bg=self.panel_color)
        self.tiles_canvas.configure(yscrollcommand=self.tiles_scrollbar.set)
        self.tiles_scrollbar.pack(side="right", fill="y")
        self.tiles_canvas.pack(side="left", fill="both", expand=True)
        self.canvas_window = self.tiles_canvas.create_window((0, 0), window=self.tiles_frame, anchor="nw")
        self.tiles_frame.bind("<Configure>", lambda e: self.tiles_canvas.configure(scrollregion=self.tiles_canvas.bbox("all")))
        self.tiles_canvas.bind('<Configure>', lambda e: self.tiles_canvas.itemconfig(self.canvas_window, width=e.width))
        self.tiles_canvas.bind("<Enter>", lambda e: self.tiles_canvas.bind_all("<MouseWheel>", self._on_status_mousewheel))
        self.tiles_canvas.bind("<Leave>", lambda e: self.tiles_canvas.unbind_all("<MouseWheel>"))
        self.tiles_canvas_frame.pack(fill="both", expand=True)

        # High-Performance Treeview View (for >100 nodes or user override)
        self.status_tree_frame = tk.Frame(top_container, bg=self.panel_color, height=240)
        cols_st = ("IP", "Name", "Group", "Floor", "Latency", "Status")
        self.status_tree = ttk.Treeview(self.status_tree_frame, columns=cols_st, show="headings", style="NOC.Treeview", height=8)
        self.status_tree.heading("IP", text="IP 位址", command=lambda: self.sort_status_tree("IP", False))
        self.status_tree.heading("Name", text="設備名稱 (Hostname)", command=lambda: self.sort_status_tree("Name", False))
        self.status_tree.heading("Group", text="資產群組", command=lambda: self.sort_status_tree("Group", False))
        self.status_tree.heading("Floor", text="樓層標籤", command=lambda: self.sort_status_tree("Floor", False))
        self.status_tree.heading("Latency", text="當前延遲", command=lambda: self.sort_status_tree("Latency", False))
        self.status_tree.heading("Status", text="測試結果", command=lambda: self.sort_status_tree("Status", False))

        self.status_tree.column("IP", width=140, anchor="center")
        self.status_tree.column("Name", width=180, anchor="w")
        self.status_tree.column("Group", width=120, anchor="center")
        self.status_tree.column("Floor", width=100, anchor="center")
        self.status_tree.column("Latency", width=110, anchor="center")
        self.status_tree.column("Status", width=110, anchor="center")

        st_scroll = ttk.Scrollbar(self.status_tree_frame, orient="vertical", command=self.status_tree.yview)
        self.status_tree.configure(yscrollcommand=st_scroll.set)
        st_scroll.pack(side="right", fill="y")
        self.status_tree.pack(side="left", fill="both", expand=True)

        self.status_tree.bind("<<TreeviewSelect>>", self._on_status_tree_select)
        self.status_tree.bind("<Double-1>", lambda e: self.edit_selected_ip())
        self.status_tree.tag_configure('offline', background='#4C1D24', foreground='#FCA5A5')
        self.status_tree.tag_configure('online', background='#1F2937', foreground='#F3F4F6')
        self.status_tree.tag_configure('disabled', background='#374151', foreground='#9CA3AF')
        
        # 🚨 異常節點速查區 (Real IP Fault Audit Table)
        self.fault_audit_frame = tk.LabelFrame(
            self.tab_status,
            text=" 🚨 異常節點速查區 (Real IP Fault Audit Table) ",
            bg=self.panel_color,
            fg="#EF4444",
            font=self.font_h1,
            bd=1,
            padx=10,
            pady=5
        )
        self.fault_audit_frame.pack(fill="x", padx=10, pady=(0, 10))

        fault_ctrl_bar = tk.Frame(self.fault_audit_frame, bg=self.panel_color)
        fault_ctrl_bar.pack(fill="x", pady=(0, 4))

        tk.Label(
            fault_ctrl_bar,
            text="即時追蹤與定位全廠區離線 FAIL / 高延遲警告節點 (NOC Admin 實體 IP 速查模式):",
            bg=self.panel_color,
            fg=self.text_muted,
            font=self.font_h3
        ).pack(side="left", padx=5)

        self.btn_toggle_real_ip = tk.Button(
            fault_ctrl_bar,
            text="🔓 顯示/隱藏實體 IP (NOC Admin)",
            font=self.font_btn,
            bg="#0284C7",
            fg="#FFFFFF",
            activebackground="#0369A1",
            activeforeground="#FFFFFF",
            relief="flat",
            cursor="hand2",
            padx=10,
            pady=3,
            command=self.toggle_real_ip
        )
        self.btn_toggle_real_ip.pack(side="right", padx=5)

        fault_tree_container = tk.Frame(self.fault_audit_frame, bg=self.panel_color)
        fault_tree_container.pack(fill="x", expand=True)

        cols_fault = ("name", "ip", "group", "floor", "status", "latency", "fault_time", "quick_diag")
        self.tree_fault_audit = ttk.Treeview(
            fault_tree_container,
            columns=cols_fault,
            show="headings",
            style="NOC.Treeview",
            height=5
        )

        self.tree_fault_audit.heading("name", text="設備名稱 (Hostname)")
        self.tree_fault_audit.heading("ip", text="實體 IP 位址")
        self.tree_fault_audit.heading("group", text="資產群組")
        self.tree_fault_audit.heading("floor", text="樓層標籤")
        self.tree_fault_audit.heading("status", text="狀態")
        self.tree_fault_audit.heading("latency", text="延遲 (ms)")
        self.tree_fault_audit.heading("fault_time", text="異常發生時間")
        self.tree_fault_audit.heading("quick_diag", text="快速診斷")

        self.tree_fault_audit.column("name", width=160, anchor="w")
        self.tree_fault_audit.column("ip", width=130, anchor="center")
        self.tree_fault_audit.column("group", width=110, anchor="center")
        self.tree_fault_audit.column("floor", width=90, anchor="center")
        self.tree_fault_audit.column("status", width=90, anchor="center")
        self.tree_fault_audit.column("latency", width=100, anchor="center")
        self.tree_fault_audit.column("fault_time", width=160, anchor="center")
        self.tree_fault_audit.column("quick_diag", width=320, anchor="w")

        fault_scroll = ttk.Scrollbar(fault_tree_container, orient="vertical", command=self.tree_fault_audit.yview)
        self.tree_fault_audit.configure(yscrollcommand=fault_scroll.set)
        fault_scroll.pack(side="right", fill="y")
        self.tree_fault_audit.pack(side="left", fill="x", expand=True)

        self.tree_fault_audit.tag_configure("fail", background="#450A0A", foreground="#FCA5A5")
        self.tree_fault_audit.tag_configure("warn", background="#451A03", foreground="#FDE68A")

        self.tree_fault_audit.bind("<Double-1>", self.on_fault_audit_double_click)

        self.chart_frame = tk.Frame(self.tab_status, bg=self.panel_color)
        self.chart_frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self.fig = None
        self.ax = None
        self.canvas = None

    def toggle_real_ip(self):
        self.show_real_ip = not getattr(self, 'show_real_ip', True)
        if hasattr(self, 'btn_toggle_real_ip'):
            if self.show_real_ip:
                self.btn_toggle_real_ip.config(text="🔓 顯示/隱藏實體 IP (NOC Admin): 顯示實體 IP", bg="#0284C7")
            else:
                self.btn_toggle_real_ip.config(text="🔒 顯示/隱藏實體 IP (NOC Admin): 隱蔽 IP", bg="#374151")
        self.update_fault_audit_table()

    def on_fault_audit_double_click(self, event):
        selected = self.tree_fault_audit.selection()
        if not selected:
            return
        item_id = selected[0]
        if item_id.startswith("fault_"):
            target_ip = item_id[6:]
            self.select_ip(target_ip)
            self.edit_selected_ip(target_ip)

    def update_fault_audit_table(self):
        if not hasattr(self, 'tree_fault_audit'):
            return

        for item in self.tree_fault_audit.get_children():
            self.tree_fault_audit.delete(item)

        with self.lock:
            targets_copy = dict(self.targets)
            status_copy = dict(self.current_status)
            history_copy = dict(self.history)

        threshold = self.app_settings.get('tracert_threshold', 60)
        now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        show_real_ip = getattr(self, 'show_real_ip', True)

        for ip, data in targets_copy.items():
            if not data.get('enabled', True):
                continue

            name = data.get('name', ip)
            group = data.get('group', '預設群組')
            floor = data.get('floor', '未指定')
            status = status_copy.get(ip, "未知")

            lats = history_copy.get(ip, {}).get("latencies", [])
            lat = lats[-1] if lats else None

            is_failing = status in ["斷線", "FAIL"] or lat is None
            is_warning = False
            if not is_failing and lat is not None:
                if lat > threshold or status in ["高延遲", "警告", "WARN"]:
                    is_warning = True

            if is_failing or is_warning:
                if ip not in self.fault_times:
                    self.fault_times[ip] = now_str
                fault_time = self.fault_times[ip]

                display_ip = ip if show_real_ip else mask_ip_address_in_text(ip)

                if is_failing:
                    st_label = "FAIL"
                    lat_label = "Timeout"
                    diag_msg = "連線逾時 - 建議發動 TraceRoute 路由追蹤與硬體檢查"
                    tag = "fail"
                else:
                    st_label = "高延遲"
                    lat_label = f"{lat} ms"
                    diag_msg = f"回應延遲 {lat}ms 超過警示門檻 ({threshold}ms) - 網路可能擁塞"
                    tag = "warn"

                self.tree_fault_audit.insert(
                    "", tk.END, iid=f"fault_{ip}",
                    values=(name, display_ip, group, floor, st_label, lat_label, fault_time, diag_msg),
                    tags=(tag,)
                )
            else:
                if ip in self.fault_times:
                    del self.fault_times[ip]

    def reset_status_filters(self):
        self.var_search_filter.set("")
        self.var_group_filter.set("所有資產群組")
        self.rebuild_tiles()

    def get_existing_groups(self):
        groups = set(["核心設備", "伺服器", "網路設備", "產線 AP", "預設群組"])
        with self.lock:
            for d in self.targets.values():
                if g := d.get('group'):
                    groups.add(g)
        return sorted(list(groups))

    def get_existing_floors(self):
        floors = set(["1F", "2F", "3F", "4F", "5F", "B1", "B2", "機房", "未指定"])
        with self.lock:
            for d in self.targets.values():
                if fl := d.get('floor'):
                    floors.add(fl)
        return sorted(list(floors))

    def update_group_filter_options(self):
        groups = set(["所有資產群組"])
        with self.lock:
            for d in self.targets.values():
                if g := d.get('group'): groups.add(g)
        existing = self.get_existing_groups()
        existing_fl = self.get_existing_floors()
        if hasattr(self, 'combo_group_filter'):
            self.combo_group_filter['values'] = sorted(list(groups))
        if hasattr(self, 'combo_add_group'):
            self.combo_add_group['values'] = existing
        if hasattr(self, 'combo_add_floor'):
            self.combo_add_floor['values'] = existing_fl
        if hasattr(self, 'combo_qedit_group'):
            self.combo_qedit_group['values'] = existing
        if hasattr(self, 'combo_qedit_floor'):
            self.combo_qedit_floor['values'] = existing_fl
        if hasattr(self, 'combo_node_group_filter'):
            self.combo_node_group_filter['values'] = ["全部群組"] + existing
        if hasattr(self, 'combo_node_floor_filter'):
            self.combo_node_floor_filter['values'] = ["全部樓層"] + existing_fl

    def on_search_filter_changed(self, *args):
        self.search_filter_text = self.var_search_filter.get().strip().lower()
        self.rebuild_tiles()

    def _on_status_mousewheel(self, event):
        self.tiles_canvas.yview_scroll(int(-1*(event.delta/120)), "units")

    def _on_status_tree_select(self, event):
        selected = self.status_tree.selection()
        if selected:
            ip = selected[0]
            self.select_ip(ip)

    def sort_status_tree(self, col, reverse):
        l = [(self.status_tree.set(k, col), k) for k in self.status_tree.get_children('')]
        if col == "Latency":
            def sort_key(x):
                val = x[0].replace(' ms', '').replace('Timeout', '9999').replace('等待...', '-1').replace('-', '-1')
                try: return int(val)
                except: return 9999
            l.sort(key=sort_key, reverse=reverse)
        else:
            l.sort(reverse=reverse)
        for index, (val, k) in enumerate(l):
            self.status_tree.move(k, '', index)
        self.status_tree.heading(col, command=lambda: self.sort_status_tree(col, not reverse))

    def _populate_status_tree(self, filtered_targets):
        if not hasattr(self, 'status_tree'): return
        for item in self.status_tree.get_children():
            self.status_tree.delete(item)

        with self.lock:
            status_copy = dict(self.current_status)
            history_copy = {k: list(v["latencies"]) for k, v in self.history.items()}

        for ip, data in filtered_targets.items():
            name = data['name']
            group = data.get('group', '預設群組')
            floor = data.get('floor', '未指定')
            enabled = data.get('enabled', True)
            status = status_copy.get(ip, "等待檢測...")
            if not enabled:
                tag, lat_text, stat_text = 'disabled', "-", "已停用"
            else:
                tag = 'offline' if status in ['斷線', 'FAIL'] else 'online'
                lats = history_copy.get(ip, [])
                lat_text = "等待..." if not lats else f"{lats[-1]} ms"
                stat_text = "FAIL" if status in ['斷線', 'FAIL'] else ("PASS" if status in ['正常', 'PASS'] else status)

            self.status_tree.insert("", "end", iid=ip, values=(ip, name, group, floor, lat_text, stat_text), tags=(tag,))

    def rebuild_tiles(self, force=False):
        if not force and hasattr(self, 'tab_status') and not self._is_tab_visible(self.tab_status):
            self._dirty_tabs['status'] = True
            return
        self._dirty_tabs['status'] = False
        # Cancel any previous chunk rendering in progress
        self._rebuild_render_id = getattr(self, '_rebuild_render_id', 0) + 1
        current_render_id = self._rebuild_render_id

        for widget in self.tiles_frame.winfo_children(): widget.destroy()
        for col_i in range(24):
            self.tiles_frame.grid_columnconfigure(col_i, weight=0)

        self.tiles = {}
        with self.lock:
            if not self.targets:
                self.selected_ip = None
                self.update_charts()
                return
            targets_copy = dict(self.targets)
            status_copy = dict(self.current_status)

        filtered_targets = {}
        for ip, d in targets_copy.items():
            name = str(d.get('name') or '')
            group = d.get('group', '預設群組')
            floor = d.get('floor', '未指定')
            status = status_copy.get(ip, "未知")
            
            match_search = not self.search_filter_text or (self.search_filter_text in name.lower() or self.search_filter_text in str(group or '').lower() or self.search_filter_text in str(floor or '').lower())
            match_group = (self.selected_group_filter == "所有資產群組") or (group == self.selected_group_filter)
            match_offline = (not getattr(self, 'show_only_offline', False)) or (status in ["斷線", "FAIL"])

            if match_search and match_group and match_offline:
                filtered_targets[ip] = d
            
        if not filtered_targets:
            if hasattr(self, 'status_tree'):
                for item in self.status_tree.get_children():
                    self.status_tree.delete(item)
            tk.Label(self.tiles_frame, text="沒有符合搜尋或過濾條件的設備節點。", bg=self.panel_color, fg=self.text_muted, font=self.font_h2).pack(pady=30)
            return

        if self.selected_ip not in filtered_targets: self.selected_ip = list(filtered_targets.keys())[0]

        view_mode = self.var_view_mode.get() if hasattr(self, 'var_view_mode') else "自動偵測 (Auto)"
        use_treeview = False
        if view_mode == "高效表格 (Treeview)":
            use_treeview = True
        elif view_mode == "自動偵測 (Auto)" and len(filtered_targets) > 100:
            use_treeview = True

        if use_treeview and hasattr(self, 'status_tree_frame'):
            self.tiles_canvas_frame.pack_forget()
            self.status_tree_frame.pack(fill="both", expand=True)
            self._populate_status_tree(filtered_targets)
            self.update_charts()
            self.update_alert_banner()
            return
        else:
            if hasattr(self, 'status_tree_frame'):
                self.status_tree_frame.pack_forget()
            self.tiles_canvas_frame.pack(fill="both", expand=True)

        target_items = list(filtered_targets.items())
        target_items.sort(key=lambda item: 0 if status_copy.get(item[0], "未知") in ["斷線", "FAIL"] else 1)

        col_setting = getattr(self, 'var_tiles_cols', None)
        col_val = col_setting.get() if col_setting else "一列 4 格"
        if "4 格" in col_val:
            cols = 4
        elif "6 格" in col_val:
            cols = 6
        elif "12 格" in col_val:
            cols = 12
        else:
            cols = 8

        batch_size = 25

        def render_chunk(start_idx):
            if current_render_id != getattr(self, '_rebuild_render_id', 0):
                return  # Abort stale rendering
            
            end_idx = min(start_idx + batch_size, len(target_items))
            for i in range(start_idx, end_idx):
                ip, data = target_items[i]
                name = data['name']
                is_failing = status_copy.get(ip, "未知") in ["斷線", "FAIL"]
                border_bg = "#DC2626" if is_failing else self.panel_color
                border_width = 3 if is_failing else 2
                
                tile_border = tk.Frame(self.tiles_frame, bg=border_bg, bd=border_width)
                tile_border.grid(row=i // cols, column=i % cols, padx=3, pady=3, sticky="nsew")
                self.tiles_frame.grid_columnconfigure(i % cols, weight=1)
                btn = tk.Button(tile_border, text=f"{name}\n...", font=self.font_h3,
                                bg="#450A0A" if is_failing else "#1F2937",
                                fg="#FFFFFF" if is_failing else "#F3F4F6",
                                relief="flat", height=2, cursor="hand2", 
                                command=lambda target_ip=ip: self.select_ip(target_ip))
                btn.bind("<Double-1>", lambda e, target_ip=ip: self.edit_selected_ip(target_ip))
                btn.pack(fill="both", expand=True, padx=1, pady=1)
                self.tiles[ip] = {'button': btn, 'border': tile_border}

            self.update_tiles_color()

            if end_idx < len(target_items):
                self.root.after(1, lambda: render_chunk(end_idx))
            else:
                self.update_charts()
                self.update_alert_banner()

        render_chunk(0)

    def select_ip(self, ip):
        self.selected_ip = ip
        self.update_tiles_color()
        self.update_charts()

    def update_tiles_color(self):
        with self.lock:
            if not self.targets: return
            targets_copy = dict(self.targets)
            status_copy = dict(self.current_status)
            history_copy = {k: list(v["latencies"]) for k, v in self.history.items()}

        if hasattr(self, 'status_tree_frame') and self.status_tree_frame.winfo_viewable():
            for item in self.status_tree.get_children():
                ip = item
                if ip in targets_copy:
                    data = targets_copy[ip]
                    name = data['name']
                    group = data.get('group', '預設群組')
                    floor = data.get('floor', '未指定')
                    enabled = data.get('enabled', True)
                    status = status_copy.get(ip, "等待檢測...")
                    if not enabled:
                        tag, lat_text, stat_text = 'disabled', "-", "已停用"
                    else:
                        tag = 'offline' if status in ['斷線', 'FAIL'] else 'online'
                        lats = history_copy.get(ip, [])
                        lat_text = "等待..." if not lats else f"{lats[-1]} ms"
                        stat_text = "FAIL" if status in ['斷線', 'FAIL'] else ("PASS" if status in ['正常', 'PASS'] else status)
                    self.status_tree.item(ip, values=(ip, name, group, floor, lat_text, stat_text), tags=(tag,))
            
        col_setting = getattr(self, 'var_tiles_cols', None)
        col_val = col_setting.get() if col_setting else "一列 4 格"
        if "4 格" in col_val: max_len = 24
        elif "6 格" in col_val: max_len = 16
        elif "12 格" in col_val: max_len = 8
        else: max_len = 12

        for ip, tile in self.tiles.items():
            if ip not in targets_copy: continue
            is_enabled = targets_copy[ip]['enabled']
            name = targets_copy[ip]['name']
            display_name = name if len(name) <= max_len else name[:max_len-2] + ".."
            
            if not is_enabled:
                bg, fg, txt = "#1F2937", "#6B7280", "已停用"
                border_color = self.color_accent if ip == self.selected_ip else self.panel_color
                tile['border'].config(bg=border_color, bd=2)
            else:
                status = status_copy.get(ip, "等待檢測...")
                lats = history_copy.get(ip, [])
                lat = lats[-1] if lats else 0
                if status in ["斷線", "FAIL"]:
                    bg = "#450A0A"
                    fg = "#FFFFFF"
                    txt = "🚨 FAIL"
                    border_color = "#38BDF8" if ip == self.selected_ip else "#DC2626"
                    tile['border'].config(bg=border_color, bd=3)
                elif status in ["正常", "PASS"]:
                    if lat > self.app_settings.get('tracert_threshold', 60):
                        bg, fg, txt = self.color_warning, "#FFFFFF", f"{lat}ms"
                    else:
                        bg, fg, txt = self.color_online, "#FFFFFF", f"{lat}ms"
                    border_color = self.color_accent if ip == self.selected_ip else self.panel_color
                    tile['border'].config(bg=border_color, bd=2)
                else:
                    bg, fg, txt = "#374151", "#9CA3AF", "..."
                    border_color = self.color_accent if ip == self.selected_ip else self.panel_color
                    tile['border'].config(bg=border_color, bd=2)
                
            tile['button'].config(bg=bg, fg=fg, text=f"{display_name}\n{txt}")

    def update_charts(self, force=False):
        if getattr(self, 'canvas', None) is None or getattr(self, 'fig', None) is None:
            return
        if not force and hasattr(self, 'tab_status') and not self._is_tab_visible(self.tab_status):
            return
        self.fig.clf()
        ax = self.fig.add_subplot(111, facecolor=self.panel_color)
        
        with self.lock:
            if not self.selected_ip or self.selected_ip not in self.history or self.selected_ip not in self.targets: 
                ax.text(0.5, 0.5, "尚無節點資料", color="#555555", ha="center", va="center", fontsize=14)
                self.canvas.draw()
                return
            is_enabled = self.targets[self.selected_ip]['enabled']
            name = self.targets[self.selected_ip]['name']
            group = self.targets[self.selected_ip].get('group', '預設群組')
            floor = self.targets[self.selected_ip].get('floor', '未指定')
            times = list(self.history[self.selected_ip].get("times", []))
            lats = list(self.history[self.selected_ip].get("latencies", []))

        ax.tick_params(colors="#9CA3AF", labelsize=9)
        ax.spines['top'].set_visible(False)
        ax.spines['right'].set_visible(False)
        ax.spines['left'].set_visible(False)
        ax.spines['bottom'].set_color("#374151")
        
        if not is_enabled:
            ax.text(0.5, 0.5, "該節點已停用監控", color="#6B7280", ha="center", va="center", fontsize=14)
        elif lats:
            valid_lats = [v for v in lats if v > 0]
            min_l = min(valid_lats) if valid_lats else 0
            max_l = max(valid_lats) if valid_lats else 0
            avg_l = int(sum(valid_lats)/len(valid_lats)) if valid_lats else 0
            
            label_text = f"[{group} / {floor}] Hostname: {name}  |  最小: {min_l}ms  最大: {max_l}ms  平均: {avg_l}ms"
            
            ax.plot(times, lats, color="#38BDF8", linewidth=2.5, alpha=0.25) 
            ax.plot(times, lats, color="#38BDF8", linewidth=1.5, marker="o", markersize=4, label=label_text)
            ax.fill_between(times, lats, color="#38BDF8", alpha=0.08)
            ax.legend(facecolor=self.panel_color, edgecolor=self.panel_color, labelcolor="#E5E7EB", fontsize=11, loc="upper left")
            ax.grid(True, axis='y', color="#1F2937", linestyle="-", linewidth=1) 
            for tick in ax.get_xticklabels(): tick.set_rotation(25)
        self.fig.subplots_adjust(left=0.04, right=0.98, top=0.90, bottom=0.22)
        self.canvas.draw()

    # ================= 整合 1：單點診斷與萬用排查 (Host Diagnostics & Tools) =================
    def build_deep_diag_tab(self):
        top_ctrl = tk.Frame(self.tab_deep_diag, bg=self.panel_color)
        top_ctrl.pack(fill="x")
        self.add_help_btn(top_ctrl, "Deep Diagnostics")
        
        ctrl_frame = tk.Frame(self.tab_deep_diag, bg=self.panel_color)
        ctrl_frame.pack(fill="x", padx=15, pady=8)
        
        tk.Label(ctrl_frame, text="排查目標 IP / 網域名稱:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=5)
        self.var_diag_ip = tk.StringVar(value="8.8.8.8")
        tk.Entry(ctrl_frame, textvariable=self.var_diag_ip, bg="#1F2937", fg="white", font=self.font_code, width=22, relief="flat").pack(side="left", padx=5, ipady=3)
        
        ttk.Button(ctrl_frame, text="開始深度體檢", style="Test.TButton", command=self.run_deep_diagnostics).pack(side="left", padx=6)
        ttk.Button(ctrl_frame, text="Ping", style="Setting.TButton", command=lambda: self.run_terminal_cmd("ping")).pack(side="left", padx=3)
        ttk.Button(ctrl_frame, text="TraceRoute", style="Setting.TButton", command=lambda: self.run_terminal_cmd("tracert")).pack(side="left", padx=3)
        ttk.Button(ctrl_frame, text="NSLookup", style="Setting.TButton", command=lambda: self.run_terminal_cmd("nslookup")).pack(side="left", padx=3)
        ttk.Button(ctrl_frame, text="IPConfig", style="Setting.TButton", command=lambda: self.run_terminal_cmd("ipconfig")).pack(side="left", padx=3)
        ttk.Button(ctrl_frame, text="清除終端", style="StopSub.TButton", command=lambda: self.run_terminal_cmd("CLEAR")).pack(side="left", padx=8)

        main_paned = ttk.PanedWindow(self.tab_deep_diag, orient="vertical")
        main_paned.pack(fill="both", expand=True, padx=15, pady=8)

        upper_paned = ttk.PanedWindow(main_paned, orient="horizontal")
        main_paned.add(upper_paned, weight=1)

        left_frame = tk.LabelFrame(upper_paned, text=" 📊 ICMP 延遲抖動與常用 Port 門口服務檢測 ", bg=self.panel_color, fg=self.color_accent, font=self.font_h2)
        upper_paned.add(left_frame, weight=1)
        
        self.txt_diag_stats = tk.Text(left_frame, bg="#0F172A", fg="#38BDF8", font=self.font_code, borderwidth=0)
        self.txt_diag_stats.pack(fill="both", expand=True, padx=5, pady=5)
        
        right_frame = tk.LabelFrame(upper_paned, text=" 🗺️ TraceRoute 路由地圖與 DNS 解析 ", bg=self.panel_color, fg=self.color_accent, font=self.font_h2)
        upper_paned.add(right_frame, weight=1)
        
        self.txt_diag_trace = tk.Text(right_frame, bg="#0F172A", fg="#A78BFA", font=self.font_code, borderwidth=0)
        self.txt_diag_trace.pack(fill="both", expand=True, padx=5, pady=5)

        lower_frame = tk.LabelFrame(main_paned, text=" 📟 萬用排查命令行終端 (Live Terminal) ", bg=self.panel_color, fg=self.color_accent, font=self.font_h2)
        main_paned.add(lower_frame, weight=1)

        self.txt_terminal = tk.Text(lower_frame, bg="#0F172A", fg="#34D399", font=self.font_code, borderwidth=0)
        t_scroll = ttk.Scrollbar(lower_frame, command=self.txt_terminal.yview)
        self.txt_terminal.config(yscrollcommand=t_scroll.set)
        t_scroll.pack(side="right", fill="y")
        self.txt_terminal.pack(side="left", fill="both", expand=True, padx=5, pady=5)

    def run_deep_diagnostics(self):
        target = self.var_diag_ip.get().strip()
        if not target:
            messagebox.showwarning("警告", "請輸入診斷目標 IP 或網域名稱！")
            return
        
        self.txt_diag_stats.delete("1.0", tk.END)
        self.txt_diag_trace.delete("1.0", tk.END)
        self.txt_diag_stats.insert(tk.END, f"正在針對 {target} 進行深度診斷，請稍候...\n\n")
        self.txt_diag_trace.insert(tk.END, f"正在進行 TraceRoute 路由追蹤與 DNS 解析...\n\n")
        
        def worker():
            lats = []
            for _ in range(10):
                lat = self.get_latency_via_ping(target, count=1)
                if lat is not None: lats.append(lat)
                time.sleep(0.1)
                
            if lats:
                min_lat, max_lat, avg_lat = min(lats), max(lats), sum(lats)/len(lats)
                jitter = max_lat - min_lat
                stats_str = f"=== ICMP Ping 統計報告 (10 次測試) ===\n"
                stats_str += f"封包接收率: {len(lats)}/10 ({len(lats)*10}%)\n"
                stats_str += f"最小延遲: {min_lat} ms\n"
                stats_str += f"最大延遲: {max_lat} ms\n"
                stats_str += f"平均延遲: {avg_lat:.1f} ms\n"
                stats_str += f"Jitter 抖動值: {jitter} ms\n\n"
            else:
                stats_str = "10 次 ICMP 測試全部 Timeout 失敗。\n\n"
                
            common_ports = [(80, "HTTP網頁"), (443, "HTTPS安全網頁"), (22, "SSH遠端指令"), (3389, "RDP遠端桌面"), (53, "DNS域名解析"), (445, "SMB檔案分享"), (8080, "Alt HTTP服務"), (3306, "MySQL資料庫")]
            stats_str += f"=== 常用通訊埠 (Port) 門口服務連通性檢查 ===\n"
            for port, service in common_ports:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(1.0)
                    res = s.connect_ex((target, port))
                    s.close()
                    stats_str += f"  - Port {port:<5} ({service:<12}): {'開啟' if res == 0 else '關閉/阻擋'}\n"
                except: stats_str += f"  - Port {port:<5} ({service:<12}): 測試失敗\n"
                
            self.root.after(0, lambda: self.txt_diag_stats.insert(tk.END, stats_str))
            
            try:
                startupinfo = subprocess.STARTUPINFO()
                startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                trace_res = subprocess.check_output(["tracert", "-d", "-h", "15", "-w", "800", target], startupinfo=startupinfo, text=True, errors='replace')
            except Exception as e: trace_res = f"TraceRoute 失敗: {e}"
            
            try:
                ptr_res = socket.gethostbyaddr(target)[0]
            except: ptr_res = "無法反解 PTR 紀錄"
            
            trace_str = f"=== DNS 反解資訊 ===\nPTR 主機名: {ptr_res}\n\n"
            trace_str += f"=== TraceRoute 路由跳數地圖 ===\n{trace_res}"
            self.root.after(0, lambda: self.txt_diag_trace.insert(tk.END, trace_str))

        threading.Thread(target=worker, daemon=True).start()

    def run_terminal_cmd(self, action):
        if action == "CLEAR":
            self.txt_terminal.delete("1.0", tk.END)
            return
        target_ip = self.var_diag_ip.get().strip() if hasattr(self, 'var_diag_ip') else "8.8.8.8"
        if not target_ip and action not in ["ipconfig"]:
            self.txt_terminal.insert(tk.END, "\n請先輸入要排查的 IP 或是網域！\n")
            return
            
        if action == "ping": cmd_args = ["ping", "-n", "4", target_ip]
        elif action == "tracert": cmd_args = ["tracert", "-d", "-h", "15", target_ip]
        elif action == "nslookup": cmd_args = ["nslookup", target_ip]
        elif action == "ipconfig": cmd_args = ["ipconfig", "/all"]
        else: return
        
        self.txt_terminal.insert(tk.END, f"\n> {' '.join(cmd_args)}\n")
        self.txt_terminal.yview(tk.END)
        
        def _execute():
            try:
                startupinfo = subprocess.STARTUPINFO()
                startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                result = subprocess.check_output(cmd_args, startupinfo=startupinfo, text=True, stderr=subprocess.STDOUT, errors='replace')
                self.root.after(0, lambda: self.txt_terminal.insert(tk.END, result))
            except subprocess.CalledProcessError as e:
                self.root.after(0, lambda: self.txt_terminal.insert(tk.END, f"指令執行失敗: {e.output}"))
            self.root.after(0, lambda: self.txt_terminal.yview(tk.END))

        threading.Thread(target=_execute, daemon=True).start()

    # ================= 實作：網段自動掃描 =================
    def build_subnet_tab(self):
        top_ctrl = tk.Frame(self.tab_subnet, bg=self.panel_color)
        top_ctrl.pack(fill="x")
        self.add_help_btn(top_ctrl, "Subnet Discovery")
        
        ctrl_frame = tk.Frame(self.tab_subnet, bg=self.panel_color)
        ctrl_frame.pack(fill="x", padx=15, pady=5)
        
        tk.Label(ctrl_frame, text="掃描範圍 (支援 192.168.1.1-30, /24 或 逗號分隔):", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=5)
        self.var_subnet = tk.StringVar(value="192.168.1.1-20")
        tk.Entry(ctrl_frame, textvariable=self.var_subnet, bg="#1F2937", fg="white", font=self.font_code, width=30, relief="flat").pack(side="left", padx=5, ipady=3)
        
        ttk.Button(ctrl_frame, text="掃描網段", style="Test.TButton", command=self.run_subnet_scan).pack(side="left", padx=10)
        ttk.Button(ctrl_frame, text="勾選加入監控", style="Action.TButton", command=self.import_selected_subnet_nodes).pack(side="left", padx=10)
        
        progress_frame = tk.Frame(self.tab_subnet, bg=self.panel_color)
        progress_frame.pack(fill="x", padx=15, pady=5)
        self.lbl_subnet_progress = tk.Label(progress_frame, text="就緒", bg=self.panel_color, fg=self.text_muted, font=self.font_h3)
        self.lbl_subnet_progress.pack(side="left", padx=5)
        
        self.subnet_progressbar = ttk.Progressbar(progress_frame, orient="horizontal", style="NOC.Horizontal.TProgressbar", mode="determinate")
        self.subnet_progressbar.pack(side="left", fill="x", expand=True, padx=5)

        self.subnet_tree = ttk.Treeview(self.tab_subnet, columns=("Select", "IP", "Latency", "Status"), show="headings", style="NOC.Treeview")
        self.subnet_tree.heading("Select", text="選擇", command=lambda: self.sort_subnet_treeview("Select", False))
        self.subnet_tree.heading("IP", text="探索到的 IP 位址", command=lambda: self.sort_subnet_treeview("IP", False))
        self.subnet_tree.heading("Latency", text="回應延遲", command=lambda: self.sort_subnet_treeview("Latency", False))
        self.subnet_tree.heading("Status", text="測試結果", command=lambda: self.sort_subnet_treeview("Status", False))
        
        self.subnet_tree.column("Select", width=80, anchor="center")
        self.subnet_tree.column("IP", width=250, anchor="center")
        self.subnet_tree.column("Latency", width=150, anchor="center")
        self.subnet_tree.column("Status", width=150, anchor="center")
        self.subnet_tree.pack(fill="both", expand=True, padx=15, pady=(0, 15))

    def sort_subnet_treeview(self, col, reverse=False):
        """
        全功能網段探索 Treeview 欄位排序
        - IP: 32-bit 數學整數排序 via int(ipaddress.ip_address(x))
        - Latency: 數值 ms 排序
        - Status / Select: 文字排序
        帶有升遞/降遞 (▲/▼) 切換指示器
        """
        children = self.subnet_tree.get_children('')
        if not children:
            return

        items = [(self.subnet_tree.set(k, col), k) for k in children]

        if col == "IP":
            def ip_key(x):
                try:
                    return int(ipaddress.ip_address(str(x[0]).strip()))
                except Exception:
                    return 0
            items.sort(key=ip_key, reverse=reverse)
        elif col == "Latency":
            def latency_key(x):
                val_str = str(x[0]).replace(' ms', '').replace('ms', '').strip()
                try:
                    return float(val_str)
                except ValueError:
                    return 999999.0
            items.sort(key=latency_key, reverse=reverse)
        else:
            items.sort(key=lambda x: str(x[0]), reverse=reverse)

        for index, (val, k) in enumerate(items):
            self.subnet_tree.move(k, '', index)

        col_base_titles = {
            "Select": "選擇",
            "IP": "探索到的 IP 位址",
            "Latency": "回應延遲",
            "Status": "測試結果"
        }

        for c, base_title in col_base_titles.items():
            if c == col:
                indicator = " ▼" if reverse else " ▲"
                self.subnet_tree.heading(c, text=f"{base_title}{indicator}", command=lambda c_col=c: self.sort_subnet_treeview(c_col, not reverse))
            else:
                self.subnet_tree.heading(c, text=base_title, command=lambda c_col=c: self.sort_subnet_treeview(c_col, False))

    def run_subnet_scan(self):
        raw = self.var_subnet.get().strip()
        if not raw: return
        
        ip_list = []
        try:
            tokens = [x.strip() for x in re.split(r'[,;]+', raw) if x.strip()]
            for token in tokens:
                if '-' in token:
                    parts = [p.strip() for p in token.split('-', 1)]
                    start_part, end_part = parts[0], parts[1]
                    if '.' in end_part:
                        start_ip = ipaddress.ip_address(start_part)
                        end_ip = ipaddress.ip_address(end_part)
                        for ip_int in range(int(start_ip), int(end_ip) + 1):
                            ip_list.append(str(ipaddress.ip_address(ip_int)))
                    else:
                        base, start_str = start_part.rsplit('.', 1)
                        start_num, end_num = int(start_str), int(end_part)
                        for i in range(start_num, end_num + 1):
                            ip_list.append(f"{base}.{i}")
                elif '/' in token:
                    net = ipaddress.ip_network(token, strict=False)
                    hosts = [str(ip) for ip in (net.hosts() if net.num_addresses > 2 else net)]
                    ip_list.extend(hosts)
                else:
                    ip_list.append(token)
        except Exception as e:
            messagebox.showerror("錯誤", f"網段格式不正確: {e}")
            return
            
        for item in self.subnet_tree.get_children(): self.subnet_tree.delete(item)
        total_ips = len(ip_list)
        self.subnet_progressbar["value"] = 0
        self.subnet_progressbar["maximum"] = total_ips
        self.lbl_subnet_progress.config(text=f"掃描中 0/{total_ips}")
        
        workers = self.get_dynamic_max_workers(len(ip_list))
        ping_c = self.app_settings.get('ping_count', 1)

        def worker():
            completed = 0
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
                futures = {executor.submit(self.get_latency_via_ping, ip, count=ping_c): ip for ip in ip_list}
                for future in concurrent.futures.as_completed(futures):
                    completed += 1
                    ip = futures[future]
                    lat = future.result()
                    
                    self.root.after(0, lambda c=completed, t=total_ips: (
                        self.subnet_progressbar.config(value=c),
                        self.lbl_subnet_progress.config(text=f"掃描中 {c}/{t}")
                    ))
                    
                    if lat is not None:
                        self.root.after(0, lambda target_ip=ip, latency=lat: self.subnet_tree.insert("", "end", values=("[X]", target_ip, f"{latency} ms", "PASS")))

            self.root.after(0, lambda: self.lbl_subnet_progress.config(text=f"掃描完成 (共發現在線設備)"))

        threading.Thread(target=worker, daemon=True).start()

    def import_selected_subnet_nodes(self):
        selected = self.subnet_tree.selection()
        if not selected:
            messagebox.showwarning("提示", "請在下方列表中選取要匯入的設備。")
            return
        added = 0
        ip_vals = [self.subnet_tree.item(s, "values")[1] for s in selected]
        with self.lock:
            for ip_val in ip_vals:
                if ip_val not in self.targets:
                    self.targets[ip_val] = {"name": f"探索設備_{ip_val}", "group": "探索資產", "floor": "未指定", "enabled": True}
                    self.history[ip_val] = {"times": deque(maxlen=self.history_limit), "latencies": deque(maxlen=self.history_limit)}
                    self.current_status[ip_val] = "等待檢測..."
                    added += 1
        self.save_config()
        self.update_group_filter_options()
        self.update_tree_structure()
        self.rebuild_tiles()
        self.rebuild_check_detail_terminals()
        messagebox.showinfo("成功", f"成功匯入 {added} 個新設備！")

    # ================= 整合 2：巡檢報告與歷史 Log (Audit & Log Center) =================
    def build_audit_log_tab(self):
        top_ctrl = tk.Frame(self.tab_audit_log, bg=self.panel_color)
        top_ctrl.pack(fill="x")
        self.add_help_btn(top_ctrl, "Audit & Logs")

        main_paned = ttk.PanedWindow(self.tab_audit_log, orient="vertical")
        main_paned.pack(fill="both", expand=True, padx=15, pady=8)

        upper_frame = tk.LabelFrame(main_paned, text=" 🚀 網路單次巡檢與 CSV 報告生成 (IP 已全數隱蔽) ", bg=self.panel_color, fg=self.color_accent, font=self.font_h1, padx=10, pady=5)
        main_paned.add(upper_frame, weight=1)

        ctrl_frame = tk.Frame(upper_frame, bg=self.panel_color)
        ctrl_frame.pack(fill="x", pady=4)

        ttk.Button(ctrl_frame, text="執行全廠巡檢 (進度儀表視窗)", style="Test.TButton", command=self.cmd_check_now).pack(side="left", padx=6)
        ttk.Button(ctrl_frame, text="匯出 CSV 戰情報告 (僅留 Hostname)", style="Setting.TButton", command=lambda: self.export_audit_report("csv")).pack(side="left", padx=6)
        ttk.Button(ctrl_frame, text="寄送巡檢報告信件", style="Action.TButton", command=self.cmd_send_report).pack(side="left", padx=6)

        self.txt_audit_output = tk.Text(upper_frame, bg="#0F172A", fg="#F3F4F6", font=self.font_code, borderwidth=0, height=8)
        self.txt_audit_output.pack(fill="both", expand=True, padx=5, pady=5)

        lower_frame = tk.LabelFrame(main_paned, text=" 📂 歷史 Log 檢視中心 (Log & CSV Viewer) ", bg=self.panel_color, fg=self.color_accent, font=self.font_h1, padx=10, pady=5)
        main_paned.add(lower_frame, weight=2)

        log_paned = ttk.PanedWindow(lower_frame, orient="horizontal")
        log_paned.pack(fill="both", expand=True, pady=4)

        left_frame = tk.Frame(log_paned, bg=self.panel_color)
        log_paned.add(left_frame, weight=1)
        ttk.Button(left_frame, text="手動掃描紀錄檔案", style="Setting.TButton", command=self.scan_log_files).pack(fill="x", padx=5, pady=5)
        
        tk.Label(left_frame, text="每日長時監控日誌", font=self.font_h2, bg=self.panel_color, fg=self.color_accent).pack(anchor="w", pady=(5,0), padx=5)
        self.list_monitor_logs = tk.Listbox(left_frame, bg="#1E293B", fg="#F8FAFC", font=self.font_h3, selectbackground="#3B82F6", borderwidth=0, height=6)
        self.list_monitor_logs.pack(fill="both", expand=True, padx=5, pady=5)
        self.list_monitor_logs.bind('<<ListboxSelect>>', self.on_log_select)
        
        tk.Label(left_frame, text="巡檢報告與斷線紀錄 (CSV/Log)", font=self.font_h2, bg=self.panel_color, fg=self.color_online).pack(anchor="w", pady=(5,0), padx=5)
        self.list_single_logs = tk.Listbox(left_frame, bg="#1E293B", fg="#F8FAFC", font=self.font_h3, selectbackground=self.color_online, borderwidth=0, height=6)
        self.list_single_logs.pack(fill="both", expand=True, padx=5, pady=5)
        self.list_single_logs.bind('<<ListboxSelect>>', self.on_log_select)

        right_frame = tk.Frame(log_paned, bg=self.panel_color)
        log_paned.add(right_frame, weight=3)

        ctrl_right = tk.Frame(right_frame, bg=self.panel_color)
        ctrl_right.pack(fill="x", pady=2)
        self.lbl_current_log = tk.Label(ctrl_right, text="目前檢視: -", font=self.font_h2, bg=self.panel_color, fg=self.text_primary)
        self.lbl_current_log.pack(side="left", padx=5)
        
        tk.Label(ctrl_right, text=" 關鍵字搜尋:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=(15, 5))
        self.var_log_search = tk.StringVar()
        self.var_log_search.trace_add("write", lambda *args: self.refresh_log())
        tk.Entry(ctrl_right, textvariable=self.var_log_search, bg="#1F2937", fg="white", font=self.font_code, width=16, relief="flat").pack(side="left", padx=5, ipady=3)
        
        ttk.Button(ctrl_right, text="用 Excel / 記事本開啟", style="Log.TButton", command=self.open_log_file).pack(side="right", padx=4)
        ttk.Button(ctrl_right, text="清空檔案", style="StopSub.TButton", command=self.clear_log).pack(side="right", padx=4)
        ttk.Button(ctrl_right, text="重新載入", style="Setting.TButton", command=self.refresh_log).pack(side="right", padx=4)

        text_frame = tk.Frame(right_frame, bg="#1E293B", bd=1)
        text_frame.pack(fill="both", expand=True, padx=5, pady=5)
        self.txt_log = tk.Text(text_frame, bg="#0F172A", fg="#F8FAFC", font=self.font_code, wrap="word", borderwidth=0)
        self.txt_log.pack(side="left", fill="both", expand=True, padx=5, pady=5)
        scrollbar = ttk.Scrollbar(text_frame, command=self.txt_log.yview)
        scrollbar.pack(side="right", fill="y")
        self.txt_log.config(yscrollcommand=scrollbar.set)
        
        self.txt_log.tag_configure("error", foreground=self.color_offline)
        self.txt_log.tag_configure("normal", foreground="#38BDF8")
        self.txt_log.tag_configure("system", foreground="#A78BFA")
        self.scan_log_files()

    def export_audit_report(self, fmt="csv"):
        with self.lock:
            enabled_ips = [ip for ip, d in self.targets.items() if d['enabled']]
            targets_copy = dict(self.targets)
            status_copy = dict(self.current_status)
            history_copy = dict(self.history)
            
        if not enabled_ips:
            messagebox.showwarning("警告", "沒有啟用的監控節點。")
            return
            
        now_str = datetime.now().strftime('%Y%m%d_%H%M%S')
        nic_name = self.app_settings.get('selected_nic_name', '預設網卡')
        nic_mac = self.app_settings.get('selected_nic_mac', '未知')
        now_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        filepath = filedialog.asksaveasfilename(
            defaultextension=".xlsx",
            initialfile=f"NOC_AuditReport_{now_str}.xlsx",
            filetypes=[("Excel 活頁簿 (*.xlsx)", "*.xlsx"), ("CSV 戰情報告 (*.csv)", "*.csv"), ("LOG 自動對齊文字檔 (*.log)", "*.log")]
        )
        if not filepath: return
        
        ext = os.path.splitext(filepath)[1].lower()
        
        rows = []
        for ip in enabled_ips:
            lat = history_copy[ip]["latencies"][-1] if ip in history_copy and history_copy[ip]["latencies"] else 0
            name = targets_copy[ip]['name']
            group = targets_copy[ip].get('group', '預設群組')
            floor = targets_copy[ip].get('floor', '未指定')
            st = status_copy.get(ip, "未知")
            if st in ["正常", "PASS"]:
                st_label = "PASS"
            elif st in ["斷線", "FAIL"] or "FAIL" in str(st):
                st_label = "FAIL"
            else:
                st_label = "PENDING"
            rows.append([sanitize_hostname(name), group, floor, st_label, f"{lat}", now_time])

        if ext == ".xlsx":
            try:
                wb = openpyxl.Workbook()
                ws = wb.active
                ws.title = "巡檢戰情報告"

                font_header_title = Font(name="微軟正黑體", size=14, bold=True, color="1E3A8A")
                font_table_hdr = Font(name="微軟正黑體", size=11, bold=True, color="FFFFFF")
                fill_table_hdr = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
                align_center = Alignment(horizontal="center", vertical="center")

                ws.append(["=== 全廠網路巡檢報告 (IP 已隱蔽) ==="])
                ws.cell(row=1, column=1).font = font_header_title
                
                ws.append(["測試發送網卡:", nic_name, "產生時間:", now_time])
                ws.append(["巡檢目標總數:", len(rows)])
                ws.append([])

                table_start_row = 5
                headers = ["設備名稱(Hostname)", "資產群組", "樓層標籤", "測試結果", "當前延遲(ms)", "測試時間"]
                ws.append(headers)
                
                for c_idx in range(1, len(headers) + 1):
                    cell = ws.cell(row=table_start_row, column=c_idx)
                    cell.font = font_table_hdr
                    cell.fill = fill_table_hdr
                    cell.alignment = align_center

                for r in rows:
                    ws.append(r)

                for col in ws.columns:
                    max_w = 0
                    col_letter = get_column_letter(col[0].column)
                    for cell in col:
                        if cell.row < table_start_row:
                            continue
                        val_str = str(cell.value) if cell.value is not None else ''
                        display_w = sum(2 if ord(c) > 127 else 1 for c in val_str)
                        if display_w > max_w: max_w = display_w
                    ws.column_dimensions[col_letter].width = max(max_w + 5, 14)

                wb.save(filepath)
                messagebox.showinfo("成功", f"Excel 最適欄寬戰情報告 (IP 已隱蔽) 匯出完成！\n檔案: {os.path.basename(filepath)}")
            except Exception as e:
                messagebox.showerror("錯誤", f"匯出 Excel 報告失敗: {e}")
        elif ext == ".log":
            try:
                def get_vis_w(text):
                    return sum(2 if ord(c) > 127 else 1 for c in str(text))

                def pad_vis(text, target_w):
                    s = str(text)
                    vis_w = get_vis_w(s)
                    return s + ' ' * max(0, target_w - vis_w)

                name_w = max([get_vis_w(r[0]) for r in rows] + [get_vis_w('設備名稱(Hostname)')]) + 2
                grp_w = max([get_vis_w(r[1]) for r in rows] + [get_vis_w('資產群組')]) + 2
                flr_w = max([get_vis_w(r[2]) for r in rows] + [get_vis_w('樓層標籤')]) + 2
                with open(filepath, 'w', encoding='utf-8') as f:
                    f.write(f"=== 網路巡檢報告 (.LOG 格式, IP 已全數隱蔽) ===\n")
                    f.write(f"測試發送網卡: {nic_name} (MAC: {nic_mac})\n")
                    f.write(f"產生時間: {now_time}\n")
                    f.write("=" * (name_w + grp_w + flr_w + 50) + "\n")
                    h_name = pad_vis('設備名稱(Hostname)', name_w)
                    h_grp = pad_vis('資產群組', grp_w)
                    h_flr = pad_vis('樓層標籤', flr_w)
                    h_res = pad_vis('測試結果', 14)
                    h_lat = pad_vis('當前延遲', 10)
                    f.write(f"{h_name} | {h_grp} | {h_flr} | {h_res} | {h_lat} | {'測試時間'}\n")
                    f.write("-" * (name_w + grp_w + flr_w + 50) + "\n")
                    for r in rows:
                        r0 = pad_vis(r[0], name_w)
                        r1 = pad_vis(r[1], grp_w)
                        r2 = pad_vis(r[2], flr_w)
                        r3 = pad_vis(r[3], 14)
                        r4 = pad_vis(r[4], 10)
                        f.write(f"{r0} | {r1} | {r2} | {r3} | {r4} | {str(r[5])}\n")
                    f.write("=" * (name_w + grp_w + flr_w + 50) + "\n")
                    f.flush()
                    try: os.fsync(f.fileno())
                    except: pass
                messagebox.showinfo("成功", f"LOG 欄寬自動對齊報告 (IP 已隱蔽) 匯出完成！\n檔案: {os.path.basename(filepath)}")
            except Exception as e:
                messagebox.showerror("錯誤", f"匯出 LOG 報告失敗: {e}")
        else:
            try:
                with open(filepath, 'w', newline='', encoding='utf-8-sig') as f:
                    writer = csv.writer(f)
                    writer.writerow(["=== 網路巡檢報告 (IP 已全數隱蔽) ==="])
                    writer.writerow(["測試發送網卡", nic_name])
                    writer.writerow(["產生時間", now_time])
                    writer.writerow([])
                    writer.writerow(["設備名稱(Hostname)", "資產群組", "樓層標籤", "測試結果", "當前延遲(ms)", "測試時間"])
                    for r in rows:
                        writer.writerow(r)
                    f.flush()
                    try: os.fsync(f.fileno())
                    except: pass
                messagebox.showinfo("成功", f"CSV 戰情報告 (IP 已隱蔽) 匯出完成！\n檔案: {os.path.basename(filepath)}")
            except Exception as e:
                messagebox.showerror("錯誤", f"匯出 CSV 報告失敗: {e}")

    def scan_log_files(self):
        if not hasattr(self, 'list_monitor_logs') or not hasattr(self, 'list_single_logs'): return
        self.list_monitor_logs.delete(0, tk.END)
        self.list_single_logs.delete(0, tk.END)
        self._log_file_paths = {}

        log_dir = self.get_valid_log_dir()
        reports_dir = self.get_reports_dir()
        alert_dir = self.get_alert_logs_dir()

        try:
            # 1. 掃描 MonitorLog (系統輪轉日誌)
            monitor_files = []
            for d in [alert_dir, log_dir]:
                if os.path.exists(d):
                    for f in os.listdir(d):
                        if f.startswith("MonitorLog") and f not in self._log_file_paths:
                            self._log_file_paths[f] = os.path.join(d, f)
                            monitor_files.append(f)
            monitor_files.sort(reverse=True)

            # 2. 掃描 SingleTest / ScheduleTest / Alert 巡檢報告與告警檔
            single_files = []
            for d in [reports_dir, alert_dir, log_dir]:
                if os.path.exists(d):
                    for f in os.listdir(d):
                        if (f.startswith("SingleTest_") or f.startswith("Alert_") or f.startswith("ScheduleTest_")) and (f.endswith(".log") or f.endswith(".csv") or f.endswith(".xlsx")) and f not in self._log_file_paths:
                            self._log_file_paths[f] = os.path.join(d, f)
                            single_files.append(f)
            single_files.sort(reverse=True)

            for f in monitor_files: self.list_monitor_logs.insert(tk.END, f)
            for idx, f in enumerate(single_files): 
                self.list_single_logs.insert(tk.END, f)
                if f.startswith("Alert_"): self.list_single_logs.itemconfig(idx, {'fg': self.color_offline})
                elif f.startswith("ScheduleTest_"): self.list_single_logs.itemconfig(idx, {'fg': self.color_accent})
                else: self.list_single_logs.itemconfig(idx, {'fg': self.color_online})
        except Exception as e: logging.error(f"讀取資料夾失敗: {e}")

    def on_log_select(self, event):
        widget = event.widget
        selection = widget.curselection()
        if not selection: return
        if widget == self.list_monitor_logs: self.list_single_logs.selection_clear(0, tk.END)
        else: self.list_monitor_logs.selection_clear(0, tk.END)
        filename = widget.get(selection[0])

        full_path = getattr(self, '_log_file_paths', {}).get(filename)
        if not full_path or not os.path.exists(full_path):
            log_dir = self.get_valid_log_dir()
            full_path = os.path.join(log_dir, filename)

        self.current_viewing_log = full_path
        self.lbl_current_log.config(text=f"目前檢視: {filename}")
        self.refresh_log()

    def refresh_log(self):
        if not hasattr(self, 'txt_log'): return
        self.txt_log.config(state="normal")
        self.txt_log.delete("1.0", tk.END)
        filter_kw = self.var_log_search.get().strip().lower() if hasattr(self, 'var_log_search') else ""
        
        if self.current_viewing_log and os.path.exists(self.current_viewing_log):
            try:
                with open(self.current_viewing_log, "r", encoding="utf-8-sig", errors="replace") as f:
                    for line in f:
                        if filter_kw and filter_kw not in line.lower():
                            continue
                            
                        if "[WARNING]" in line or "[ERROR]" in line or "斷線" in line or "FAIL" in line or "Timeout" in line or "TraceRoute" in line or "NSLookup" in line:
                            self.txt_log.insert(tk.END, line, "error")
                        elif "恢復連線" in line or "正常" in line or "PASS" in line or "在線" in line:
                            self.txt_log.insert(tk.END, line, "normal")
                        elif "系統啟動" in line or "單次巡檢" in line or "===" in line or "排查報告" in line or "預約排程" in line:
                            self.txt_log.insert(tk.END, line, "system")
                        else:
                            self.txt_log.insert(tk.END, line)
            except Exception as e: self.txt_log.insert(tk.END, f"無法讀取日誌檔：{e}\n", "error")
        else: self.txt_log.insert(tk.END, "請由左側選擇日誌檔案。\n", "system")
        self.txt_log.config(state="disabled")
        self.txt_log.yview(tk.END)

    def clear_log(self):
        if not self.current_viewing_log or not os.path.exists(self.current_viewing_log): return
        if messagebox.askyesno("確認清空", f"確定要清空 {os.path.basename(self.current_viewing_log)} 嗎？"):
            try:
                with open(self.current_viewing_log, "w", encoding="utf-8") as f: f.write("")
                self.refresh_log()
            except Exception as e: messagebox.showerror("錯誤", f"無法清空日誌：{e}")

    def open_log_file(self):
        if self.current_viewing_log and os.path.exists(self.current_viewing_log): os.startfile(self.current_viewing_log)
        else: messagebox.showwarning("找不到檔案", "請先選擇日誌檔案。")

    # ================= 實作：Check Detail 動態日誌牆 (智能精簡版：預設聚焦異常/高延遲或關鍵字精選，上限 18 台) =================
    def build_check_detail_tab(self):
        top_ctrl = tk.Frame(self.tab_check_detail, bg=self.panel_color)
        top_ctrl.pack(fill="x", padx=12, pady=6)

        tk.Label(top_ctrl, text="顯示模式:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=(4, 4))
        self.var_cd_mode = tk.StringVar(value="🔥 僅顯示異常與高延遲 (建議)")
        cb_cd = ttk.Combobox(
            top_ctrl, textvariable=self.var_cd_mode,
            values=["🔥 僅顯示異常與高延遲 (建議)", "📋 顯示前 18 台重點設備"],
            width=26, state="readonly", font=self.font_h2
        )
        cb_cd.pack(side="left", padx=(0, 10))
        cb_cd.bind("<<ComboboxSelected>>", lambda e: self.rebuild_check_detail_terminals(force=True))

        tk.Label(top_ctrl, text="🔍 盯梢過濾 (名稱/IP/樓層):", bg=self.panel_color, fg=self.color_accent, font=self.font_h2).pack(side="left", padx=(4, 4))
        self.var_cd_search = tk.StringVar(value="")
        ent_cd = tk.Entry(top_ctrl, textvariable=self.var_cd_search, bg="#1F2937", fg="white", insertbackground="white", width=20, font=self.font_h2, relief="flat")
        ent_cd.pack(side="left", padx=(0, 6), ipady=3)
        ent_cd.bind("<Return>", lambda e: self.rebuild_check_detail_terminals(force=True))

        ttk.Button(top_ctrl, text="🔄 刷新動態牆", style="Action.TButton", command=lambda: self.rebuild_check_detail_terminals(force=True)).pack(side="left", padx=4)
        self.lbl_cd_info = tk.Label(top_ctrl, text="", bg=self.panel_color, fg="#9CA3AF", font=self.font_h2)
        self.lbl_cd_info.pack(side="left", padx=(10, 4))

        self.add_help_btn(top_ctrl, "Check Detail")
        
        self.cd_canvas = tk.Canvas(self.tab_check_detail, bg=self.panel_color, highlightthickness=0)
        scrollbar = ttk.Scrollbar(self.tab_check_detail, orient="vertical", command=self.cd_canvas.yview)
        self.cd_frame = tk.Frame(self.cd_canvas, bg=self.panel_color)
        self.cd_canvas.configure(yscrollcommand=scrollbar.set)
        
        scrollbar.pack(side="right", fill="y")
        self.cd_canvas.pack(side="left", fill="both", expand=True)
        self.cd_canvas_window = self.cd_canvas.create_window((0, 0), window=self.cd_frame, anchor="nw")
        
        self.cd_frame.bind("<Configure>", lambda e: self.cd_canvas.configure(scrollregion=self.cd_canvas.bbox("all")))
        self.cd_canvas.bind('<Configure>', lambda e: self.cd_canvas.itemconfig(self.cd_canvas_window, width=e.width))

        self.tab_check_detail.bind("<Enter>", lambda e: self.cd_canvas.bind_all("<MouseWheel>", self._on_cd_mousewheel))
        self.tab_check_detail.bind("<Leave>", lambda e: self.cd_canvas.unbind_all("<MouseWheel>"))

    def _on_cd_mousewheel(self, event):
        self.cd_canvas.yview_scroll(int(-1*(event.delta/120)), "units")

    def rebuild_check_detail_terminals(self, force=False):
        if not force and hasattr(self, 'tab_check_detail') and not self._is_tab_visible(self.tab_check_detail):
            self._dirty_tabs['check_detail'] = True
            return
        self._dirty_tabs['check_detail'] = False

        self._cd_render_id = getattr(self, '_cd_render_id', 0) + 1
        current_cd_id = self._cd_render_id

        for widget in self.cd_frame.winfo_children(): widget.destroy()
        self.cd_terminals.clear()
        
        with self.lock:
            targets_copy = dict(self.targets)
            status_copy = dict(self.current_status)
            history_copy = {k: list(v.get("latencies", [])) for k, v in self.history.items()}
            threshold = self.app_settings.get('tracert_threshold', 60)

        mode = self.var_cd_mode.get() if hasattr(self, 'var_cd_mode') else "🔥 僅顯示異常與高延遲 (建議)"
        kw = self.var_cd_search.get().strip().lower() if hasattr(self, 'var_cd_search') else ""

        candidates = []
        for ip, d in targets_copy.items():
            if not d.get('enabled', True):
                continue
            name = str(d.get('name', ip))
            group = str(d.get('group', '預設群組'))
            floor = str(d.get('floor', '未指定'))
            if kw and (kw not in ip.lower() and kw not in name.lower() and kw not in group.lower() and kw not in floor.lower()):
                continue

            st = status_copy.get(ip, "等待檢測...")
            lats = history_copy.get(ip, [])
            last_lat = lats[-1] if lats else 0
            is_fail = st in ["斷線", "FAIL"]
            is_warn = (not is_fail) and (last_lat > threshold)

            if kw:
                # 使用者有指定關鍵字時直接顯示符合的設備 (異常優先排前)
                priority = 0 if is_fail else (1 if is_warn else 2)
                candidates.append((priority, ip))
            elif "異常" in mode:
                if is_fail or is_warn:
                    candidates.append((0 if is_fail else 1, ip))
            else:
                priority = 0 if is_fail else (1 if is_warn else 2)
                candidates.append((priority, ip))

        candidates.sort(key=lambda x: x[0])
        MAX_WALL_CARDS = 18
        enabled_ips = [ip for _, ip in candidates[:MAX_WALL_CARDS]]

        if hasattr(self, 'lbl_cd_info'):
            self.lbl_cd_info.config(text=f"目前顯示 {len(enabled_ips)} 台（符合 {len(candidates)} 台，上限 {MAX_WALL_CARDS} 台以確保極致流暢）")

        if not enabled_ips:
            empty_msg = "✅ 全廠所有啟用節點目前均正常運作中！\n（如需單獨盯梢特定設備，請於上方輸入名稱／IP／樓層關鍵字後按 Enter）" if ("異常" in mode and not kw) else "沒有符合篩選條件的啟用節點。"
            tk.Label(self.cd_frame, text=empty_msg, bg=self.panel_color, fg="#34D399" if ("異常" in mode and not kw) else self.text_muted, font=self.font_h1, justify="center").pack(pady=60)
            return

        cols = 3 
        batch_size = 9

        def render_cd_chunk(start_idx):
            if current_cd_id != getattr(self, '_cd_render_id', 0):
                return
            if not self._is_tab_visible(self.tab_check_detail):
                # 使用者已切離動態牆分頁，中止剩餘背景建構並標記下次切回再補建
                self._dirty_tabs['check_detail'] = True
                return
            end_idx = min(start_idx + batch_size, len(enabled_ips))
            for i in range(start_idx, end_idx):
                ip = enabled_ips[i]
                name = targets_copy[ip]['name']
                group = targets_copy[ip].get('group', '預設群組')
                floor = targets_copy[ip].get('floor', '未指定')

                box = tk.LabelFrame(self.cd_frame, text=f" [{group} / {floor}] Hostname: {name} ", bg=self.panel_color, fg=self.color_accent, font=self.font_h2, bd=1)
                box.grid(row=i // cols, column=i % cols, padx=8, pady=8, sticky="nsew")
                self.cd_frame.grid_columnconfigure(i % cols, weight=1)
                
                txt = tk.Text(box, bg="#0F172A", fg="#A78BFA", font=self.font_code, height=6, width=38, borderwidth=0)
                txt.tag_configure("error", foreground=self.color_offline)
                txt.tag_configure("normal", foreground="#A78BFA")
                txt.pack(fill="both", expand=True, padx=4, pady=4)
                buf = self._cd_log_buffers.get(ip)
                if buf:
                    for msg_line, tag_name in buf:
                        txt.insert(tk.END, msg_line + "\n", tag_name)
                    txt.yview(tk.END)
                else:
                    txt.insert(tk.END, "等待連線...\n")
                txt.config(state="disabled")
                
                txt.bind("<MouseWheel>", self._on_cd_mousewheel)
                box.bind("<MouseWheel>", self._on_cd_mousewheel)
                self.cd_terminals[ip] = txt

            if end_idx < len(enabled_ips):
                self.root.after(1, lambda: render_cd_chunk(end_idx))

        render_cd_chunk(0)

    def append_to_cd_terminal(self, ip, message, color_tag="normal"):
        # 先寫入極輕量純記憶體環形緩衝區 (微秒級，不觸碰 Tkinter 元件)
        buf = self._cd_log_buffers.get(ip)
        if buf is None:
            buf = deque(maxlen=15)
            self._cd_log_buffers[ip] = buf
        buf.append((message, color_tag))

        # 僅在「即時動態牆」分頁可見時才更新畫面上的 Text 控制項
        if not hasattr(self, 'tab_check_detail') or not self._is_tab_visible(self.tab_check_detail):
            return
        if ip in self.cd_terminals:
            txt = self.cd_terminals[ip]
            try:
                if not txt.winfo_exists():
                    return
                txt.config(state="normal")
                lines = int(txt.index('end-1c').split('.')[0])
                if lines > 15: txt.delete("1.0", "2.0")
                txt.insert(tk.END, message + "\n", color_tag)
                txt.yview(tk.END)
                txt.config(state="disabled")
            except Exception:
                pass

    # ================= 整合 3：節點與資產集中管理 (Asset, Group & Floor) =================
    def build_assets_tab(self):
        top_ctrl = tk.Frame(self.tab_assets, bg=self.panel_color)
        top_ctrl.pack(fill="x")
        self.add_help_btn(top_ctrl, "Assets")

        sub_notebook = ttk.Notebook(self.tab_assets)
        sub_notebook.pack(fill="both", expand=True, padx=15, pady=10)

        self.tab_nodes_sub = ttk.Frame(sub_notebook, style="NOC.TFrame")
        self.tab_group_sub = ttk.Frame(sub_notebook, style="NOC.TFrame")

        sub_notebook.add(self.tab_nodes_sub, text=" 監控設備節點管理 (Hostname & Floor) ")
        sub_notebook.add(self.tab_group_sub, text=" 資產群組與劃分管理 ")

        self.build_nodes_sub_content(self.tab_nodes_sub)
        self.build_group_sub_content(self.tab_group_sub)

    def build_nodes_sub_content(self, parent):
        # 1. 可收合之「＋ 新增監控設備資產」面板 (預設收合以節省筆電垂直空間，點擊工具列「＋ 新增」即可展開)
        self._add_panel_visible = False
        self.lf_add_node = tk.LabelFrame(parent, text=" ＋ 新增監控設備資產 (包含 IP, Hostname, 群組, 樓層) ", bg=self.panel_color, fg=self.color_accent, font=self.font_h1, bd=1)
        
        f_fields = tk.Frame(self.lf_add_node, bg=self.panel_color)
        f_fields.pack(fill="x", padx=10, pady=4)
        
        tk.Label(f_fields, text="IP 位址:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=(5, 2))
        self.entry_add_ip = tk.Entry(f_fields, bg="#1F2937", fg="white", insertbackground="white", width=16, font=self.font_code, relief="flat")
        self.entry_add_ip.pack(side="left", padx=(0, 10), ipady=3)
        
        tk.Label(f_fields, text="設備名稱:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=(0, 2))
        self.entry_add_name = tk.Entry(f_fields, bg="#1F2937", fg="white", insertbackground="white", width=18, font=self.font_h2, relief="flat")
        self.entry_add_name.pack(side="left", padx=(0, 10), ipady=3)
        
        tk.Label(f_fields, text="資產群組:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=(0, 2))
        self.combo_add_group = ttk.Combobox(f_fields, values=self.get_existing_groups(), width=13, font=self.font_h2)
        self.combo_add_group.pack(side="left", padx=(0, 10))
        self.combo_add_group.set("核心設備")

        tk.Label(f_fields, text="樓層標籤:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=(0, 2))
        self.combo_add_floor = ttk.Combobox(f_fields, values=self.get_existing_floors(), width=10, font=self.font_h2)
        self.combo_add_floor.pack(side="left", padx=(0, 10))
        self.combo_add_floor.set("1F")
        
        ttk.Button(f_fields, text="確認新增", style="TestSub.TButton", command=self.add_ip).pack(side="left", padx=5)
        ttk.Button(f_fields, text="收起", style="Log.TButton", command=self.toggle_add_node_panel).pack(side="left", padx=3)

        # 2. ⚡ 上方快速即時編輯列 (點選下方任一節點自動帶入，按 Enter 立即生效、無確認彈窗)
        self._qedit_orig_ip = None
        self._qedit_toast_timer = None
        self.lf_qedit = tk.LabelFrame(parent, text=" ⚡ 快速即時編輯 (點選下方節點自動帶入，修改完按 Enter 立即儲存，無彈窗) ", bg=self.panel_color, fg="#34D399", font=self.font_h1, bd=1)
        self.lf_qedit.pack(fill="x", padx=15, pady=(4, 6), ipady=2)

        f_qedit = tk.Frame(self.lf_qedit, bg=self.panel_color)
        f_qedit.pack(fill="x", padx=8, pady=3)

        tk.Label(f_qedit, text="IP:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=(2, 2))
        self.entry_qedit_ip = tk.Entry(f_qedit, bg="#1F2937", fg="#38BDF8", insertbackground="white", width=15, font=self.font_code, relief="flat")
        self.entry_qedit_ip.pack(side="left", padx=(0, 6), ipady=3)

        tk.Label(f_qedit, text="名稱:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=(0, 2))
        self.entry_qedit_name = tk.Entry(f_qedit, bg="#1F2937", fg="white", insertbackground="white", width=18, font=self.font_h2, relief="flat")
        self.entry_qedit_name.pack(side="left", padx=(0, 6), ipady=3)

        tk.Label(f_qedit, text="群組:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=(0, 2))
        self.combo_qedit_group = ttk.Combobox(f_qedit, values=self.get_existing_groups(), width=11, font=self.font_h2)
        self.combo_qedit_group.pack(side="left", padx=(0, 6))

        tk.Label(f_qedit, text="樓層:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=(0, 2))
        self.combo_qedit_floor = ttk.Combobox(f_qedit, values=self.get_existing_floors(), width=7, font=self.font_h2)
        self.combo_qedit_floor.pack(side="left", padx=(0, 6))

        self.var_qedit_enabled = tk.BooleanVar(value=True)
        tk.Checkbutton(
            f_qedit, text="啟用", variable=self.var_qedit_enabled,
            bg=self.panel_color, fg="#34D399", selectcolor="#1F2937",
            activebackground=self.panel_color, activeforeground="#34D399", font=self.font_h2
        ).pack(side="left", padx=(0, 4))

        self.var_qedit_muted = tk.BooleanVar(value=False)
        tk.Checkbutton(
            f_qedit, text="🔇靜音", variable=self.var_qedit_muted,
            bg=self.panel_color, fg="#FCD34D", selectcolor="#1F2937",
            activebackground=self.panel_color, activeforeground="#FCD34D", font=self.font_h2
        ).pack(side="left", padx=(0, 4))

        ttk.Button(f_qedit, text="💾 儲存 (Enter)", style="Action.TButton", command=self.save_quick_edit).pack(side="left", padx=3)

        self.lbl_qedit_toast = tk.Label(f_qedit, text="點選下方節點開始編輯", bg=self.panel_color, fg="#9CA3AF", font=self.font_h2)
        self.lbl_qedit_toast.pack(side="left", padx=(8, 4))

        for w in (self.entry_qedit_ip, self.entry_qedit_name, self.combo_qedit_group, self.combo_qedit_floor):
            w.bind("<Return>", lambda e: self.save_quick_edit())

        # 3. 精簡操作工具列 (含新增展開、批次靜音、批次改群組/樓層、校驗同步)
        ctrl_frame = ttk.Frame(parent, style="NOC.TFrame")
        ctrl_frame.pack(fill="x", padx=15, pady=(0, 6))
        
        ttk.Button(ctrl_frame, text="＋ 新增設備", style="TestSub.TButton", command=self.toggle_add_node_panel).pack(side="left", padx=3)
        ttk.Button(ctrl_frame, text="刪除選取", style="StopSub.TButton", command=self.delete_ip).pack(side="left", padx=3)
        ttk.Button(ctrl_frame, text="批次開關", style="Log.TButton", command=self.toggle_enable_ip).pack(side="left", padx=3)
        ttk.Button(ctrl_frame, text="🔇 批次靜音", style="Setting.TButton", command=self.toggle_mute_ip).pack(side="left", padx=3)
        ttk.Button(ctrl_frame, text="📦 批次改群組/樓層", style="Setting.TButton", command=self.bulk_edit_nodes_dialog).pack(side="left", padx=3)
        ttk.Button(ctrl_frame, text="全部啟用", style="TestSub.TButton", command=lambda: self.set_all_nodes_enabled(True)).pack(side="left", padx=3)
        ttk.Button(ctrl_frame, text="全部停用", style="StopSub.TButton", command=lambda: self.set_all_nodes_enabled(False)).pack(side="left", padx=3)
        ttk.Button(ctrl_frame, text="匯入", style="Action.TButton", command=self.import_nodes_dialog).pack(side="left", padx=3)
        ttk.Button(ctrl_frame, text="匯出", style="Action.TButton", command=self.export_yaml).pack(side="left", padx=3)
        ttk.Button(ctrl_frame, text="🔍 節點校驗", style="Setting.TButton", command=self.cmd_audit_nodes_integrity).pack(side="left", padx=3)
        
        # 4. 即時搜尋與群組/樓層過濾列 (專為 385+ 節點設計)
        search_frame = tk.Frame(parent, bg=self.panel_color)
        search_frame.pack(fill="x", padx=15, pady=(0, 6))

        tk.Label(search_frame, text="🔍 搜尋節點 (IP/名稱):", bg=self.panel_color, fg=self.color_accent, font=self.font_h2).pack(side="left", padx=(2, 4))
        self.var_node_search = tk.StringVar(value="")
        self._node_search_timer = None
        self.entry_node_search = tk.Entry(search_frame, textvariable=self.var_node_search, bg="#1F2937", fg="white", insertbackground="white", width=22, font=self.font_h2, relief="flat")
        self.entry_node_search.pack(side="left", padx=(0, 8), ipady=3)
        self.entry_node_search.bind("<KeyRelease>", self._on_node_search_changed)

        tk.Label(search_frame, text="群組:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=(4, 2))
        self.var_node_group_filter = tk.StringVar(value="全部群組")
        self.combo_node_group_filter = ttk.Combobox(search_frame, textvariable=self.var_node_group_filter, values=["全部群組"] + self.get_existing_groups(), width=12, state="readonly", font=self.font_h2)
        self.combo_node_group_filter.pack(side="left", padx=(0, 8))
        self.combo_node_group_filter.bind("<<ComboboxSelected>>", lambda e: self.update_tree_structure())

        tk.Label(search_frame, text="樓層:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=(4, 2))
        self.var_node_floor_filter = tk.StringVar(value="全部樓層")
        self.combo_node_floor_filter = ttk.Combobox(search_frame, textvariable=self.var_node_floor_filter, values=["全部樓層"] + self.get_existing_floors(), width=9, state="readonly", font=self.font_h2)
        self.combo_node_floor_filter.pack(side="left", padx=(0, 8))
        self.combo_node_floor_filter.bind("<<ComboboxSelected>>", lambda e: self.update_tree_structure())

        ttk.Button(search_frame, text="清除篩選", style="Log.TButton", command=self.clear_node_filters).pack(side="left", padx=3)

        self.lbl_node_count = tk.Label(search_frame, text="共 0 筆", bg=self.panel_color, fg="#9CA3AF", font=self.font_h2)
        self.lbl_node_count.pack(side="left", padx=(10, 4))

        self.interval_var = tk.StringVar(value="5 秒")
        self.interval_combo = ttk.Combobox(search_frame, textvariable=self.interval_var, values=["5 秒", "10 秒", "30 秒", "60 秒"], width=7, state="readonly", font=self.font_h2)
        self.interval_combo.pack(side="right", padx=4)
        self.interval_combo.bind("<<ComboboxSelected>>", self.change_interval)
        tk.Label(search_frame, text="輪詢頻率:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="right", padx=(8, 2))
        
        self.tree = ttk.Treeview(parent, columns=("IP", "Name", "Group", "Floor", "Enabled", "Latency", "Status"), show="headings", style="NOC.Treeview")
        self.tree.heading("IP", text="IP 位址", command=lambda: self.sort_treeview("IP", False))
        self.tree.heading("Name", text="設備名稱(Hostname)", command=lambda: self.sort_treeview("Name", False))
        self.tree.heading("Group", text="資產群組", command=lambda: self.sort_treeview("Group", False))
        self.tree.heading("Floor", text="樓層標籤 (Floor)", command=lambda: self.sort_treeview("Floor", False))
        self.tree.heading("Enabled", text="狀態/靜音", command=lambda: self.sort_treeview("Enabled", False))
        self.tree.heading("Latency", text="當前延遲", command=lambda: self.sort_treeview("Latency", False))
        self.tree.heading("Status", text="測試結果", command=lambda: self.sort_treeview("Status", False))
        
        self.tree.column("IP", width=140, anchor="center")
        self.tree.column("Name", width=180, anchor="w")
        self.tree.column("Group", width=130, anchor="center")
        self.tree.column("Floor", width=100, anchor="center")
        self.tree.column("Enabled", width=90, anchor="center")
        self.tree.column("Latency", width=100, anchor="center")
        self.tree.column("Status", width=100, anchor="center")
        self.tree.pack(fill="both", expand=True, padx=15, pady=(0, 12))
        
        self.tree.bind("<<TreeviewSelect>>", self._on_node_tree_select)
        self.tree.bind("<Double-1>", lambda e: self.entry_qedit_ip.focus_set() if hasattr(self, 'entry_qedit_ip') else self.edit_selected_ip())
        
        self.tree.tag_configure('offline', background='#4C1D24', foreground='#FCA5A5')
        self.tree.tag_configure('online', background='#1F2937', foreground='#F3F4F6')
        self.tree.tag_configure('disabled', background='#374151', foreground='#9CA3AF')
        self.tree.tag_configure('muted', background='#3B2F1E', foreground='#FCD34D')

    def toggle_add_node_panel(self):
        """展開或收合『新增監控設備』面板，為筆電保留最大表格檢視空間"""
        if not hasattr(self, 'lf_add_node'):
            return
        if self._add_panel_visible:
            self.lf_add_node.pack_forget()
            self._add_panel_visible = False
        else:
            self.lf_add_node.pack(fill="x", padx=15, pady=(4, 4), ipady=2, before=self.lf_qedit)
            self._add_panel_visible = True
            if hasattr(self, 'entry_add_ip'):
                self.entry_add_ip.focus_set()

    def _on_node_search_changed(self, event=None):
        """節點管理頁搜尋防抖 (120ms)，輸入時絲滑流暢不卡頓"""
        if self._node_search_timer is not None:
            try:
                self.root.after_cancel(self._node_search_timer)
            except Exception:
                pass
        self._node_search_timer = self.root.after(120, self.update_tree_structure)

    def clear_node_filters(self):
        if hasattr(self, 'var_node_search'): self.var_node_search.set("")
        if hasattr(self, 'var_node_group_filter'): self.var_node_group_filter.set("全部群組")
        if hasattr(self, 'var_node_floor_filter'): self.var_node_floor_filter.set("全部樓層")
        self.update_tree_structure()

    def build_group_sub_content(self, parent):
        lf_create = tk.LabelFrame(parent, text=" ➕ 建立全新資產群組 ", bg=self.panel_color, fg=self.color_accent, font=self.font_h1, bd=1, padx=15, pady=8)
        lf_create.pack(fill="x", padx=15, pady=(5, 10))

        f_create_row = tk.Frame(lf_create, bg=self.panel_color)
        f_create_row.pack(fill="x", pady=2)

        tk.Label(f_create_row, text="全新群組名稱:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=(5, 5))
        self.entry_new_group_name = tk.Entry(f_create_row, bg="#1F2937", fg="white", insertbackground="white", width=25, font=self.font_h2, relief="flat")
        self.entry_new_group_name.pack(side="left", padx=(0, 15), ipady=3)

        ttk.Button(f_create_row, text=" ➕ 建立群組 ", style="TestSub.TButton", command=self.cmd_create_new_group).pack(side="left", padx=5)

        lf_list = tk.LabelFrame(parent, text=" 📋 全廠區資產群組總覽與批次維護 ", bg=self.panel_color, fg=self.color_accent, font=self.font_h1, bd=1, padx=15, pady=8)
        lf_list.pack(fill="both", expand=True, padx=15, pady=(0, 15))

        btn_bar = tk.Frame(lf_list, bg=self.panel_color)
        btn_bar.pack(fill="x", pady=(0, 8))

        ttk.Button(btn_bar, text="✏️ 批次修改群組名稱", style="Setting.TButton", command=self.cmd_rename_group).pack(side="left", padx=4)
        ttk.Button(btn_bar, text="🗑️ 刪除群組", style="StopSub.TButton", command=self.cmd_delete_group).pack(side="left", padx=4)
        ttk.Button(btn_bar, text="🔄 重新整理", style="Log.TButton", command=self.refresh_group_mgr_treeview).pack(side="left", padx=4)

        tree_container = tk.Frame(lf_list, bg=self.panel_color)
        tree_container.pack(fill="both", expand=True)

        cols = ("group_name", "total_nodes", "online_nodes", "offline_nodes", "ip_preview")
        self.tree_groups = ttk.Treeview(tree_container, columns=cols, show="headings", style="NOC.Treeview")

        self.tree_groups.heading("group_name", text="資產群組名稱", command=lambda: self.sort_group_tree("group_name", False))
        self.tree_groups.heading("total_nodes", text="轄下設備總數", command=lambda: self.sort_group_tree("total_nodes", False))
        self.tree_groups.heading("online_nodes", text="PASS 數量", command=lambda: self.sort_group_tree("online_nodes", False))
        self.tree_groups.heading("offline_nodes", text="FAIL 數量", command=lambda: self.sort_group_tree("offline_nodes", False))
        self.tree_groups.heading("ip_preview", text="轄下代表 Hostname 預覽")

        self.tree_groups.column("group_name", width=220, anchor="w")
        self.tree_groups.column("total_nodes", width=120, anchor="center")
        self.tree_groups.column("online_nodes", width=120, anchor="center")
        self.tree_groups.column("offline_nodes", width=120, anchor="center")
        self.tree_groups.column("ip_preview", width=400, anchor="w")

        grp_scroll = ttk.Scrollbar(tree_container, orient="vertical", command=self.tree_groups.yview)
        self.tree_groups.configure(yscrollcommand=grp_scroll.set)
        grp_scroll.pack(side="right", fill="y")
        self.tree_groups.pack(side="left", fill="both", expand=True)

        self.tree_groups.bind("<Double-1>", lambda e: self.cmd_rename_group())
        self.refresh_group_mgr_treeview()

    def set_all_nodes_enabled(self, enabled):
        with self.lock:
            for ip in self.targets:
                self.targets[ip]['enabled'] = enabled
                if not enabled: self.current_status[ip] = "已停用"
                else: self.current_status[ip] = "等待檢測..."
        self.save_config()
        self.update_tree_structure()
        self.rebuild_tiles()
        self.rebuild_check_detail_terminals()
        self.update_dashboard()

    def cmd_audit_nodes_integrity(self):
        """開啟節點資訊完整性與 DNS/IP 一致性校驗中心 (支援一鍵同步 DHCP 漫遊 IP 與清理重複名稱)"""
        NodeIntegrityAuditWindow(self.root, self)

    def import_nodes_dialog(self):
        filepath = filedialog.askopenfilename(filetypes=[("設定檔", "*.yaml *.yml *.txt *.csv"), ("所有檔案", "*.*")])
        if not filepath: return
        
        added = 0
        ext = os.path.splitext(filepath)[1].lower()
        
        if ext in ['.yaml', '.yml']:
            with open(filepath, 'r', encoding='utf-8') as f: data = yaml.safe_load(f)
            if isinstance(data, dict):
                with self.lock:
                    for ip, val in data.items():
                        ip_str = str(ip).strip()
                        if isinstance(val, dict):
                            name = val.get("name", ip_str)
                            group = val.get("group", "預設群組")
                            floor = val.get("floor", "未指定")
                            enabled = val.get("enabled", True)
                        else:
                            name = str(val).strip()
                            group = "預設群組"
                            floor = "未指定"
                            enabled = True
                        if ip_str not in self.targets:
                            self.targets[ip_str] = {"name": name, "group": group, "floor": floor, "enabled": enabled}
                            self.history[ip_str] = {"times": deque(maxlen=self.history_limit), "latencies": deque(maxlen=self.history_limit)}
                            self.current_status[ip_str] = "等待檢測..."
                            added += 1
        else:
            with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#'): continue
                    parts = [p.strip() for p in line.split(',')]
                    ip = parts[0]
                    name = parts[1] if len(parts) > 1 else ip
                    group = parts[2] if len(parts) > 2 else "批次匯入"
                    floor = parts[3] if len(parts) > 3 else "未指定"
                    with self.lock:
                        if ip not in self.targets:
                            self.targets[ip] = {"name": name, "group": group, "floor": floor, "enabled": True}
                            self.history[ip] = {"times": deque(maxlen=self.history_limit), "latencies": deque(maxlen=self.history_limit)}
                            self.current_status[ip] = "等待檢測..."
                            added += 1
                            
        self.save_config()
        self.update_group_filter_options()
        self.update_tree_structure()
        self.rebuild_tiles()
        self.rebuild_check_detail_terminals()
        self.refresh_group_mgr_treeview()
        messagebox.showinfo("匯入成功", f"成功匯入 {added} 個新設備！並自動創建對應群組與樓層標籤。")

    def _show_qedit_toast(self, msg, color="#34D399", duration_ms=4000):
        """無干擾狀態列即時提示 (取代會中斷操作的 messagebox 成功彈窗)"""
        if not hasattr(self, 'lbl_qedit_toast'):
            return
        try:
            self.lbl_qedit_toast.config(text=msg, fg=color)
            if self._qedit_toast_timer is not None:
                try:
                    self.root.after_cancel(self._qedit_toast_timer)
                except Exception:
                    pass
            self._qedit_toast_timer = self.root.after(
                duration_ms,
                lambda: self.lbl_qedit_toast.config(text="", fg="#9CA3AF") if hasattr(self, 'lbl_qedit_toast') and self.lbl_qedit_toast.winfo_exists() else None
            )
        except Exception:
            pass

    def _on_node_tree_select(self, event=None):
        """點選節點表格任一列時，自動帶入上方快速即時編輯列"""
        if not hasattr(self, 'tree') or not hasattr(self, 'entry_qedit_ip'):
            return
        sel = self.tree.selection()
        if not sel:
            return
        vals = self.tree.item(sel[0], "values")
        if not vals:
            return
        ip = str(vals[0])
        with self.lock:
            data = self.targets.get(ip)
        if not data:
            return
        self._qedit_orig_ip = ip
        self.entry_qedit_ip.delete(0, tk.END)
        self.entry_qedit_ip.insert(0, ip)
        self.entry_qedit_name.delete(0, tk.END)
        self.entry_qedit_name.insert(0, data.get("name", ip))
        self.combo_qedit_group['values'] = self.get_existing_groups()
        self.combo_qedit_group.set(data.get("group", "預設群組"))
        self.combo_qedit_floor['values'] = self.get_existing_floors()
        self.combo_qedit_floor.set(data.get("floor", "未指定"))
        self.var_qedit_enabled.set(bool(data.get("enabled", True)))
        if hasattr(self, 'var_qedit_muted'):
            self.var_qedit_muted.set(bool(data.get("muted", False)))

    def save_quick_edit(self):
        """從上方快速編輯列立即儲存變更 (Enter 觸發、O(1) 單列更新、無彈窗)"""
        old_ip = self._qedit_orig_ip
        if not old_ip:
            sel = self.tree.selection() if hasattr(self, 'tree') else ()
            if sel:
                old_ip = str(self.tree.item(sel[0], "values")[0])
        if not old_ip:
            self._show_qedit_toast("⚠️ 請先點選下方列表中的節點", color="#FBBF24")
            return

        new_ip = self.entry_qedit_ip.get().strip()
        new_name = self.entry_qedit_name.get().strip()
        new_group = self.combo_qedit_group.get().strip() or "預設群組"
        new_floor = self.combo_qedit_floor.get().strip() or "未指定"
        new_enabled = bool(self.var_qedit_enabled.get())
        new_muted = bool(self.var_qedit_muted.get()) if hasattr(self, 'var_qedit_muted') else False

        if not new_ip:
            self._show_qedit_toast("⚠️ IP 位址不能為空！", color="#F87171")
            return
        if not new_name:
            new_name = new_ip

        ok, err_msg = self._apply_node_edit(old_ip, new_ip, new_name, new_group, new_floor, new_enabled, new_muted=new_muted)
        if not ok:
            self._show_qedit_toast(f"❌ {err_msg}", color="#F87171")
            return

        self._qedit_orig_ip = new_ip
        mute_suffix = " [🔇靜音]" if new_muted else ""
        self._show_qedit_toast(f"✅ 已儲存 [{new_name}] ({new_ip}){mute_suffix}", color="#34D399")
        # 儲存後將焦點平滑移回列表並選中該列，方便使用者直接按方向鍵 ↓ 切到下一筆繼續改
        if hasattr(self, 'tree') and self.tree.exists(new_ip):
            self.tree.selection_set(new_ip)
            self.tree.focus(new_ip)
            self.tree.see(new_ip)

    def _apply_node_edit(self, old_ip, new_ip, new_name, new_group, new_floor, new_enabled, new_muted=None):
        """核心節點更新邏輯：無鎖內彈窗死鎖、O(1) 單列 Treeview 更新、非同步存檔、分頁延遲渲染"""
        ip_conflict = False
        group_changed = False
        with self.lock:
            if old_ip != new_ip and new_ip in self.targets:
                ip_conflict = True
            else:
                old_meta = self.targets.get(old_ip, {})
                old_group_val = old_meta.get("group")
                group_changed = (old_group_val != new_group)
                if new_muted is None:
                    new_muted = bool(old_meta.get("muted", False))

                # 若 IP 發生變更，安全遷移舊 IP 的歷史狀態與冷卻紀錄
                if old_ip != new_ip and old_ip in self.targets:
                    del self.targets[old_ip]
                    old_hist = self.history.pop(old_ip, None)
                    old_stat = self.current_status.pop(old_ip, "等待檢測...")
                    self.fail_counters.pop(old_ip, None)
                    self.alert_cooldowns.pop(old_ip, None)
                    self.alert_backoff_counts.pop(old_ip, None)
                    self.alerted_nodes.discard(old_ip)
                    self.analyzing_nodes.discard(old_ip)
                    if old_ip in self._cd_log_buffers:
                        self._cd_log_buffers[new_ip] = self._cd_log_buffers.pop(old_ip)
                    if old_hist:
                        self.history[new_ip] = old_hist
                    self.current_status[new_ip] = old_stat

                self.targets[new_ip] = {
                    "name": new_name,
                    "group": new_group,
                    "floor": new_floor,
                    "enabled": new_enabled,
                    "muted": bool(new_muted)
                }
                if new_ip not in self.history:
                    self.history[new_ip] = {"times": deque(maxlen=self.history_limit), "latencies": deque(maxlen=self.history_limit)}
                if not new_enabled:
                    self.current_status[new_ip] = "已停用"
                else:
                    if self.current_status.get(new_ip) == "已停用" or new_ip not in self.current_status:
                        self.current_status[new_ip] = "等待檢測..."

                status_val = self.current_status.get(new_ip, "等待檢測...")
                lats = self.history.get(new_ip, {}).get("latencies", [])
                lat_text = "-" if not new_enabled else ("等待..." if not lats else f"{lats[-1]} ms")

        # ⚠️ 衝突檢查在釋放 self.lock 之後才回傳，徹底杜絕鎖內彈窗死鎖！
        if ip_conflict:
            return False, f"IP {new_ip} 已存在於清單中！"

        # 1. 非同步防抖存檔 (0ms 阻塞 UI)
        self.save_config()

        # 2. O(1) 單列原地更新 self.tree，不再全表 385 列砍掉重塞！
        if hasattr(self, 'tree'):
            if not new_enabled:
                tag, en_text, stat_text = 'disabled', "停用", "已停用"
            else:
                en_text = "🔇 靜音" if new_muted else "啟用"
                tag = 'muted' if new_muted else ('offline' if status_val in ['斷線', 'FAIL'] else 'online')
                stat_text = "FAIL" if status_val in ['斷線', 'FAIL'] else ("PASS" if status_val in ['正常', 'PASS'] else status_val)
            new_vals = (new_ip, new_name, new_group, new_floor, en_text, lat_text, stat_text)
            if old_ip == new_ip and self.tree.exists(new_ip):
                self.tree.item(new_ip, values=new_vals, tags=(tag,))
            else:
                idx = self.tree.index(old_ip) if self.tree.exists(old_ip) else "end"
                if self.tree.exists(old_ip):
                    self.tree.delete(old_ip)
                if not self.tree.exists(new_ip):
                    self.tree.insert("", idx, iid=new_ip, values=new_vals, tags=(tag,))
                else:
                    self.tree.item(new_ip, values=new_vals, tags=(tag,))
                if getattr(self, 'current_sort_col', None) in ("IP", "Name"):
                    self.sort_treeview(self.current_sort_col, getattr(self, 'current_sort_reverse', False))

        # 3. 若群組有變動才更新下拉選單；其餘隱藏分頁只標記髒旗標 (Lazy Rendering)，0ms 負擔！
        if group_changed:
            self.update_group_filter_options()
        self._dirty_tabs['status'] = True
        self._dirty_tabs['check_detail'] = True
        self._dirty_tabs['dashboard'] = True
        self._dirty_tabs['groups'] = True

        # 若使用者正在其他可見分頁 (例如在服務狀態頁雙擊修改)，立即刷新該可見分頁
        if hasattr(self, 'tab_status') and self._is_tab_visible(self.tab_status):
            self.rebuild_tiles(force=True)
        if hasattr(self, 'tab_dashboard') and self._is_tab_visible(self.tab_dashboard):
            self.update_dashboard(force=True)

        return True, ""

    def edit_selected_ip(self, target_ip=None):
        if not target_ip:
            if hasattr(self, 'tree') and self.tree.selection():
                target_ip = self.tree.item(self.tree.selection()[0], "values")[0]
            elif hasattr(self, 'status_tree') and self.status_tree.selection():
                target_ip = self.status_tree.selection()[0]
            elif self.selected_ip:
                target_ip = self.selected_ip

        if not target_ip:
            messagebox.showwarning("提示", "請先在列表中選擇要修改的設備節點。")
            return
        
        old_ip = target_ip
        with self.lock:
            old_data = self.targets.get(old_ip, {})
            old_name = old_data.get("name", old_ip)
            old_group = old_data.get("group", "預設群組")
            old_floor = old_data.get("floor", "未指定")
            old_enabled = old_data.get("enabled", True)
            
        existing_groups = self.get_existing_groups()
        existing_floors = self.get_existing_floors()
        dlg = EditNodeDialog(self.root, old_ip, old_name, old_group, old_floor, old_enabled=old_enabled, existing_groups=existing_groups, existing_floors=existing_floors)
        self.root.wait_window(dlg)
        
        if dlg.result:
            if isinstance(dlg.result, dict):
                new_ip = dlg.result.get('ip', old_ip).strip()
                new_name = dlg.result.get('name', old_name)
                new_group = dlg.result.get('group', old_group)
                new_floor = dlg.result.get('floor', old_floor)
                new_enabled = dlg.result.get('enabled', old_enabled)
            elif len(dlg.result) == 5:
                new_ip, new_name, new_group, new_floor, new_enabled = dlg.result
                new_ip = str(new_ip).strip()
            else:
                new_ip, new_name, new_group, new_floor = dlg.result
                new_ip = str(new_ip).strip()
                new_enabled = old_enabled

            if not new_ip:
                new_ip = old_ip

            ok, err_msg = self._apply_node_edit(old_ip, new_ip, new_name, new_group, new_floor, new_enabled)
            if not ok:
                messagebox.showerror("衝突錯誤", f"無法修改為 {new_ip}：{err_msg}")
                return
            self._qedit_orig_ip = new_ip
            self._show_qedit_toast(f"✅ 已儲存 [{new_name}] ({new_ip})", color="#34D399")

    def sort_treeview(self, col, reverse):
        self.current_sort_col = col
        self.current_sort_reverse = reverse

        l = [(self.tree.set(k, col), k) for k in self.tree.get_children('')]
        if col == "Latency":
            def sort_key(x):
                val = x[0].replace(' ms', '').replace('Timeout', '9999').replace('等待...', '-1').replace('-', '-1')
                try: return int(val)
                except: return 9999
            l.sort(key=sort_key, reverse=reverse)
        elif col == "IP":
            def ip_sort_key(x):
                try:
                    parts = [int(p) for p in str(x[0]).strip().split('.')]
                    if len(parts) == 4:
                        return tuple(parts)
                except Exception:
                    pass
                return (999, str(x[0]))
            l.sort(key=ip_sort_key, reverse=reverse)
        else:
            l.sort(reverse=reverse)
            
        for index, (val, k) in enumerate(l):
            self.tree.move(k, '', index)
        self.tree.heading(col, command=lambda: self.sort_treeview(col, not reverse))

    def refresh_group_mgr_treeview(self, force=False):
        if not hasattr(self, 'tree_groups'): return
        if not force and hasattr(self, 'tab_assets') and not self._is_tab_visible(self.tab_assets):
            self._dirty_tabs['groups'] = True
            return
        self._dirty_tabs['groups'] = False
        for item in self.tree_groups.get_children():
            self.tree_groups.delete(item)

        group_stats = {}
        all_groups = set(self.get_existing_groups())

        with self.lock:
            for ip, d in self.targets.items():
                g = d.get('group', '預設群組')
                all_groups.add(g)
                if g not in group_stats:
                    group_stats[g] = {"total": 0, "online": 0, "offline": 0, "names": []}
                group_stats[g]["total"] += 1
                st = self.current_status.get(ip, "未知")
                if st in ["正常", "PASS"]: group_stats[g]["online"] += 1
                elif st in ["斷線", "FAIL"]: group_stats[g]["offline"] += 1
                group_stats[g]["names"].append(d.get('name', ip))

        for g_name in sorted(list(all_groups)):
            stats = group_stats.get(g_name, {"total": 0, "online": 0, "offline": 0, "names": []})
            preview = ", ".join(stats["names"][:3]) + ("..." if len(stats["names"]) > 3 else "")
            if not preview: preview = "(目前無轄下設備)"
            self.tree_groups.insert("", tk.END, iid=g_name, values=(g_name, str(stats["total"]), str(stats["online"]), str(stats["offline"]), preview))

    def sort_group_tree(self, col, reverse):
        l = [(self.tree_groups.set(k, col), k) for k in self.tree_groups.get_children('')]
        if col in ["total_nodes", "online_nodes", "offline_nodes"]:
            def safe_int(x):
                try:
                    return int(x[0])
                except (ValueError, TypeError):
                    return 0
            l.sort(key=safe_int, reverse=reverse)
        else:
            l.sort(reverse=reverse)
        for index, (val, k) in enumerate(l):
            self.tree_groups.move(k, '', index)
        self.tree_groups.heading(col, command=lambda: self.sort_group_tree(col, not reverse))

    def cmd_create_new_group(self):
        new_g = self.entry_new_group_name.get().strip()
        if not new_g:
            messagebox.showwarning("提示", "請輸入全新的群組名稱！")
            return

        existing = self.get_existing_groups()
        if new_g in existing:
            messagebox.showwarning("提示", f"群組 '{new_g}' 已存在！")
            return

        self.entry_new_group_name.delete(0, tk.END)
        self.update_group_filter_options()
        self.refresh_group_mgr_treeview()
        messagebox.showinfo("成功", f"成功建立新資產群組 [{new_g}]！\n您可以在新增或修改設備時點選該群組。")

    def cmd_rename_group(self):
        selected = self.tree_groups.selection()
        if not selected:
            messagebox.showwarning("提示", "請先在列表中點選欲修改名稱的資產群組！")
            return

        old_g = selected[0]
        dlg = CustomInputDialog(self.root, title="修改群組名稱", prompt=f"請輸入群組 '{old_g}' 的全新名稱:", initialvalue=old_g)
        self.root.wait_window(dlg)
        new_g = dlg.result
        if not new_g or not new_g.strip():
            return
        new_g = new_g.strip()
        if new_g == old_g:
            return

        updated_count = 0
        with self.lock:
            for ip, d in self.targets.items():
                if d.get('group') == old_g:
                    d['group'] = new_g
                    updated_count += 1

        self.save_config()
        self.update_group_filter_options()
        self.update_tree_structure()
        self.rebuild_tiles()
        self.refresh_group_mgr_treeview()
        self.update_dashboard()
        messagebox.showinfo("修改成功", f"成功將群組 [{old_g}] 批次更名為 [{new_g}]！\n共同步轉移 {updated_count} 個監控設備。")

    def cmd_delete_group(self):
        selected = self.tree_groups.selection()
        if not selected:
            messagebox.showwarning("提示", "請先在列表中點選欲刪除的資產群組！")
            return

        g_name = selected[0]
        member_ips = []
        with self.lock:
            for ip, d in self.targets.items():
                if d.get('group') == g_name:
                    member_ips.append(ip)

        if member_ips:
            ans = messagebox.askyesnocancel(
                "刪除資產群組確認",
                f"群組 [{g_name}] 目前尚有 {len(member_ips)} 個設備隸屬其中。\n\n"
                f"・按【是 (Yes)】: 將這 {len(member_ips)} 個設備批次移至「預設群組」並刪除原群組。\n"
                f"・按【否 (No)】: 連同這 {len(member_ips)} 個設備一併從系統中刪除！\n"
                f"・按【取消】: 放棄操作。"
            )
            if ans is None:
                return
            elif ans:
                with self.lock:
                    for ip in member_ips:
                        self.targets[ip]['group'] = "預設群組"
            else:
                with self.lock:
                    for ip in member_ips:
                        if ip in self.targets: del self.targets[ip]
                        if ip in self.history: del self.history[ip]
                        if ip in self.current_status: del self.current_status[ip]
        else:
            if not messagebox.askyesno("確認刪除", f"確定要刪除空白資產群組 [{g_name}] 嗎？"):
                return

        self.save_config()
        self.update_group_filter_options()
        self.update_tree_structure()
        self.rebuild_tiles()
        self.rebuild_check_detail_terminals()
        self.refresh_group_mgr_treeview()
        self.update_dashboard()
        messagebox.showinfo("成功", f"資產群組 [{g_name}] 已成功刪除！")

    # ================= 整合 4：平台與郵件範本設定 (含 Ping次數 & 併發Worker 自訂) =================
    def build_platform_tab(self):
        # 採用自適應 ScrollableContainer 確保筆電與小螢幕下所有參數、Mail 範本與底部儲存按鈕 100% 完整顯示與可點擊
        scroll_box = ScrollableContainer(self.tab_platform, bg_color=self.bg_color)
        scroll_box.pack(fill="both", expand=True)
        content_parent = scroll_box.scrollable_content

        top_ctrl = tk.Frame(content_parent, bg=self.panel_color)
        top_ctrl.pack(fill="x")
        self.add_help_btn(top_ctrl, "Platform")

        self.var_log_path = tk.StringVar(value=self.app_settings.get('log_path', ''))
        self.var_tester = tk.StringVar(value=self.app_settings.get('tester_name', ''))
        self.var_report_recip = tk.StringVar(value=self.app_settings.get('report_recipient', ''))
        self.var_alert_recip = tk.StringVar(value=self.app_settings.get('alert_recipient', ''))
        self.var_cc = tk.StringVar(value=self.app_settings.get('cc_email', ''))
        self.var_alert_cc = tk.StringVar(value=self.app_settings.get('alert_cc_email', self.app_settings.get('cc_email', '')))
        self.var_report_cc = tk.StringVar(value=self.app_settings.get('report_cc_email', self.app_settings.get('cc_email', '')))
        self.var_ping_count = tk.IntVar(value=self.app_settings.get('ping_count', 1))
        self.var_max_workers = tk.IntVar(value=self.app_settings.get('max_workers', 10))
        self.var_tracert_threshold = tk.IntVar(value=self.app_settings.get('tracert_threshold', 60))
        self.var_alert_threshold = tk.IntVar(value=self.app_settings.get('alert_threshold', 3))
        self.var_cooldown_minutes = tk.IntVar(value=self.app_settings.get('cooldown_minutes', 10))
        self.var_enable_double_check = tk.BooleanVar(value=self.app_settings.get('enable_double_check', True))
        self.var_enable_beep = tk.BooleanVar(value=self.app_settings.get('enable_beep', True))
        self.var_turbo_mode = tk.BooleanVar(value=self.app_settings.get('turbo_mode', True))

        main_box = tk.Frame(content_parent, bg=self.bg_color)
        main_box.pack(fill="both", expand=True, padx=12, pady=6)

        # 1. 上區塊：網卡與平台參數設定 (包含動態文字框：Ping次數 & 併發Thread數)
        lf_platform = tk.LabelFrame(main_box, text=" ⚙️ 網卡卡別選取與動態測試參數自訂 ", bg=self.panel_color, fg=self.color_accent, font=self.font_h1, bd=1, padx=12, pady=6)
        lf_platform.pack(fill="x", pady=(0, 8))

        f_top = tk.Frame(lf_platform, bg=self.panel_color)
        f_top.pack(fill="x", pady=2)

        tk.Label(f_top, text="選擇測試網卡:", bg=self.panel_color, fg=self.text_primary, font=self.font_h2).pack(side="left", padx=5)
        nic_values = [n['display'] for n in self.available_nics]
        self.nic_combo = ttk.Combobox(f_top, values=nic_values, width=42, state="readonly", font=self.font_h2)
        self.nic_combo.pack(side="left", padx=5)
        
        saved_idx = self.app_settings.get('selected_nic_index', 0)
        if nic_values:
            if saved_idx < len(nic_values): self.nic_combo.current(saved_idx)
            else: self.nic_combo.current(0)
        self.nic_combo.bind("<<ComboboxSelected>>", self.update_selected_nic)

        ttk.Button(f_top, text="重新整理網卡", style="Setting.TButton", command=self.cmd_refresh_nics).pack(side="left", padx=8)

        # 參數網格
        f_grid = tk.Frame(lf_platform, bg=self.panel_color)
        f_grid.pack(fill="x", pady=4)

        tk.Label(f_grid, text="系統負責人員:", bg=self.panel_color, fg="#D1D5DB", font=self.font_h2).grid(row=0, column=0, sticky="e", padx=5, pady=3)
        tk.Entry(f_grid, textvariable=self.var_tester, width=20, bg="#374151", fg="white", font=self.font_h2, relief="flat").grid(row=0, column=1, sticky="w", padx=5, pady=3)

        tk.Label(f_grid, text="巡檢報告主收件者:", bg=self.panel_color, fg="#D1D5DB", font=self.font_h2).grid(row=0, column=2, sticky="e", padx=5, pady=3)
        tk.Entry(f_grid, textvariable=self.var_report_recip, width=32, bg="#374151", fg="white", font=self.font_code, relief="flat").grid(row=0, column=3, sticky="w", padx=5, pady=3)

        tk.Label(f_grid, text="斷線告警主收件者:", bg=self.panel_color, fg="#D1D5DB", font=self.font_h2).grid(row=1, column=0, sticky="e", padx=5, pady=3)
        tk.Entry(f_grid, textvariable=self.var_alert_recip, width=28, bg="#374151", fg="white", font=self.font_code, relief="flat").grid(row=1, column=1, sticky="w", padx=5, pady=3)

        tk.Label(f_grid, text="巡檢報告 CC 副本:", bg=self.panel_color, fg="#D1D5DB", font=self.font_h2).grid(row=1, column=2, sticky="e", padx=5, pady=3)
        tk.Entry(f_grid, textvariable=self.var_report_cc, width=32, bg="#374151", fg="white", font=self.font_code, relief="flat").grid(row=1, column=3, sticky="w", padx=5, pady=3)

        tk.Label(f_grid, text="斷線告警 CC 副本:", bg=self.panel_color, fg="#D1D5DB", font=self.font_h2).grid(row=2, column=0, sticky="e", padx=5, pady=3)
        tk.Entry(f_grid, textvariable=self.var_alert_cc, width=28, bg="#374151", fg="white", font=self.font_code, relief="flat").grid(row=2, column=1, sticky="w", padx=5, pady=3)

        tk.Label(f_grid, text="預設/通用 CC 副本:", bg=self.panel_color, fg="#D1D5DB", font=self.font_h2).grid(row=2, column=2, sticky="e", padx=5, pady=3)
        tk.Entry(f_grid, textvariable=self.var_cc, width=32, bg="#374151", fg="white", font=self.font_code, relief="flat").grid(row=2, column=3, sticky="w", padx=5, pady=3)

        # 動態文字輸入框：Ping 測試次數 & 併發 Thread 數
        tk.Label(f_grid, text="單節點 Ping 次數 (次):", bg=self.panel_color, fg=self.color_accent, font=self.font_h2).grid(row=3, column=0, sticky="e", padx=5, pady=3)
        tk.Entry(f_grid, textvariable=self.var_ping_count, width=10, bg="#1F2937", fg="#38BDF8", font=self.font_h2, relief="flat").grid(row=3, column=1, sticky="w", padx=5, pady=3)

        tk.Label(f_grid, text="同時併發 Ping 執行緒數 (Workers):", bg=self.panel_color, fg=self.color_accent, font=self.font_h2).grid(row=3, column=2, sticky="e", padx=5, pady=3)
        tk.Entry(f_grid, textvariable=self.var_max_workers, width=10, bg="#1F2937", fg="#38BDF8", font=self.font_h2, relief="flat").grid(row=3, column=3, sticky="w", padx=5, pady=3)

        # 高延遲警告門檻 & 連續失敗容錯
        tk.Label(f_grid, text="高延遲警告門檻 (ms):", bg=self.panel_color, fg=self.color_accent, font=self.font_h2).grid(row=4, column=0, sticky="e", padx=5, pady=3)
        tk.Entry(f_grid, textvariable=self.var_tracert_threshold, width=10, bg="#1F2937", fg="#38BDF8", font=self.font_h2, relief="flat").grid(row=4, column=1, sticky="w", padx=5, pady=3)

        tk.Label(f_grid, text="連續失敗容錯 (次):", bg=self.panel_color, fg="#D1D5DB", font=self.font_h2).grid(row=4, column=2, sticky="e", padx=5, pady=3)
        tk.Entry(f_grid, textvariable=self.var_alert_threshold, width=10, bg="#374151", fg="white", font=self.font_h2, relief="flat").grid(row=4, column=3, sticky="w", padx=5, pady=3)

        tk.Label(f_grid, text="告警冷卻時間 (分):", bg=self.panel_color, fg="#D1D5DB", font=self.font_h2).grid(row=5, column=0, sticky="e", padx=5, pady=3)
        tk.Entry(f_grid, textvariable=self.var_cooldown_minutes, width=10, bg="#374151", fg="white", font=self.font_h2, relief="flat").grid(row=5, column=1, sticky="w", padx=5, pady=3)

        # ⚡ 大規模點位極速模式勾選框
        tk.Checkbutton(f_grid, text="⚡ 啟用 200+ 大規模點位極速加速模式 (精簡輪詢 Timeout 為 600ms，244+ 站點秒殺完成)", variable=self.var_turbo_mode, bg=self.panel_color, fg=self.color_accent, font=self.font_h2, selectcolor=self.card_bg, activebackground=self.panel_color, activeforeground=self.color_accent).grid(row=6, column=0, columnspan=4, sticky="w", padx=5, pady=4)

        # 📧 郵件客戶端自動偵測狀態列
        outlook_info = self.detect_outlook_type()
        self.lbl_outlook_status = tk.Label(
            f_grid,
            text=f"偵測到的郵件客戶端: {outlook_info['display_name']}",
            bg=self.panel_color,
            fg=self.color_accent,
            font=self.font_h2
        )
        self.lbl_outlook_status.grid(row=7, column=0, columnspan=3, sticky="w", padx=5, pady=4)

        ttk.Button(
            f_grid,
            text="🔄 重新偵測郵件環境",
            style="Log.TButton",
            command=self.cmd_refresh_outlook_status
        ).grid(row=7, column=3, sticky="e", padx=5, pady=4)

        # 2. 下區塊：✉️ Email 告警與通知郵件範本編輯器
        lf_email_tpl = tk.LabelFrame(main_box, text=" ✉️ Email 通知與警報信件範本管理 (Mail Templates) ", bg=self.panel_color, fg=self.color_accent, font=self.font_h1, bd=1, padx=12, pady=6)
        lf_email_tpl.pack(fill="both", expand=True, pady=(0, 8))

        tpl_notebook = ttk.Notebook(lf_email_tpl)
        tpl_notebook.pack(fill="both", expand=True, pady=4)

        tab_tpl_alert = ttk.Frame(tpl_notebook, style="NOC.TFrame")
        tab_tpl_rec = ttk.Frame(tpl_notebook, style="NOC.TFrame")
        tab_tpl_rep = ttk.Frame(tpl_notebook, style="NOC.TFrame")

        tpl_notebook.add(tab_tpl_alert, text=" 🚨 斷線緊急警報範本 ")
        tpl_notebook.add(tab_tpl_rec, text=" ✅ 設備連線復原範本 ")
        tpl_notebook.add(tab_tpl_rep, text=" 📊 巡檢與日報範本 ")

        # 1) 斷線警報範本面板
        f_al = tk.Frame(tab_tpl_alert, bg=self.panel_color)
        f_al.pack(fill="both", expand=True, padx=8, pady=8)
        tk.Label(f_al, text="郵件主旨 (Subject):", font=self.font_h2, bg=self.panel_color, fg=self.text_primary).pack(anchor="w")
        self.ent_tpl_alert_sub = tk.Entry(f_al, font=self.font_h2, bg="#1F2937", fg="white", relief="flat")
        self.ent_tpl_alert_sub.pack(fill="x", pady=(2, 6), ipady=3)
        self.ent_tpl_alert_sub.insert(0, self.get_email_template('alert_subject'))

        tk.Label(f_al, text="郵件內文 (Body Pattern):", font=self.font_h2, bg=self.panel_color, fg=self.text_primary).pack(anchor="w")
        self.txt_tpl_alert_body = tk.Text(f_al, font=self.font_code, bg="#0F172A", fg="#F8FAFC", borderwidth=0, height=6)
        self.txt_tpl_alert_body.pack(fill="both", expand=True, pady=2)
        self.txt_tpl_alert_body.insert(tk.END, self.get_email_template('alert_body'))

        # 2) 設備復原範本面板
        f_rc = tk.Frame(tab_tpl_rec, bg=self.panel_color)
        f_rc.pack(fill="both", expand=True, padx=8, pady=8)
        tk.Label(f_rc, text="郵件主旨 (Subject):", font=self.font_h2, bg=self.panel_color, fg=self.text_primary).pack(anchor="w")
        self.ent_tpl_rec_sub = tk.Entry(f_rc, font=self.font_h2, bg="#1F2937", fg="white", relief="flat")
        self.ent_tpl_rec_sub.pack(fill="x", pady=(2, 6), ipady=3)
        self.ent_tpl_rec_sub.insert(0, self.get_email_template('recovery_subject'))

        tk.Label(f_rc, text="郵件內文 (Body Pattern):", font=self.font_h2, bg=self.panel_color, fg=self.text_primary).pack(anchor="w")
        self.txt_tpl_rec_body = tk.Text(f_rc, font=self.font_code, bg="#0F172A", fg="#F8FAFC", borderwidth=0, height=6)
        self.txt_tpl_rec_body.pack(fill="both", expand=True, pady=2)
        self.txt_tpl_rec_body.insert(tk.END, self.get_email_template('recovery_body'))

        # 3) 巡檢與日報範本面板
        f_rp = tk.Frame(tab_tpl_rep, bg=self.panel_color)
        f_rp.pack(fill="both", expand=True, padx=8, pady=8)
        tk.Label(f_rp, text="郵件主旨 (Subject):", font=self.font_h2, bg=self.panel_color, fg=self.text_primary).pack(anchor="w")
        self.ent_tpl_rep_sub = tk.Entry(f_rp, font=self.font_h2, bg="#1F2937", fg="white", relief="flat")
        self.ent_tpl_rep_sub.pack(fill="x", pady=(2, 6), ipady=3)
        self.ent_tpl_rep_sub.insert(0, self.get_email_template('report_subject'))

        tk.Label(f_rp, text="郵件內文 (Body Pattern):", font=self.font_h2, bg=self.panel_color, fg=self.text_primary).pack(anchor="w")
        self.txt_tpl_rep_body = tk.Text(f_rp, font=self.font_code, bg="#0F172A", fg="#F8FAFC", borderwidth=0, height=6)
        self.txt_tpl_rep_body.pack(fill="both", expand=True, pady=2)
        self.txt_tpl_rep_body.insert(tk.END, self.get_email_template('report_body'))

        # 動態變數說明列與儲存按鈕
        btn_bar = tk.Frame(lf_email_tpl, bg=self.panel_color)
        btn_bar.pack(fill="x", pady=(6, 2))

        tk.Label(btn_bar, text="💡 變數: {name}=設備名, {group}=群組, {floor}=樓層, {latency}=延遲ms, {time}=時間, {tester}=人員", font=self.font_h3, bg=self.panel_color, fg="#9CA3AF").pack(side="left")

        ttk.Button(btn_bar, text="💾 儲存全站設定", style="Action.TButton", command=self.save_app_settings).pack(side="right", padx=3)
        ttk.Button(btn_bar, text="📦 匯出備份", style="Setting.TButton", command=self.export_app_settings).pack(side="right", padx=3)
        ttk.Button(btn_bar, text="📥 匯入還原", style="Setting.TButton", command=self.import_app_settings).pack(side="right", padx=3)
        ttk.Button(btn_bar, text="🔄 預設範本", style="Log.TButton", command=self.reset_default_email_templates).pack(side="right", padx=3)

        self.update_selected_nic()

    def reset_default_email_templates(self):
        if not messagebox.askyesno("恢復預設範本", "確定要將所有 Email 郵件範本恢復為系統初始預設值嗎？"):
            return

        self.ent_tpl_alert_sub.delete(0, tk.END)
        self.ent_tpl_alert_sub.insert(0, DEFAULT_EMAIL_TEMPLATES['alert_subject'])
        self.txt_tpl_alert_body.delete("1.0", tk.END)
        self.txt_tpl_alert_body.insert(tk.END, DEFAULT_EMAIL_TEMPLATES['alert_body'])

        self.ent_tpl_rec_sub.delete(0, tk.END)
        self.ent_tpl_rec_sub.insert(0, DEFAULT_EMAIL_TEMPLATES['recovery_subject'])
        self.txt_tpl_rec_body.delete("1.0", tk.END)
        self.txt_tpl_rec_body.insert(tk.END, DEFAULT_EMAIL_TEMPLATES['recovery_body'])

        self.ent_tpl_rep_sub.delete(0, tk.END)
        self.ent_tpl_rep_sub.insert(0, DEFAULT_EMAIL_TEMPLATES['report_subject'])
        self.txt_tpl_rep_body.delete("1.0", tk.END)
        self.txt_tpl_rep_body.insert(tk.END, DEFAULT_EMAIL_TEMPLATES['report_body'])

        self.save_app_settings()
        messagebox.showinfo("成功", "已成功恢復為系統預設 Email 範本！")

    def cmd_refresh_nics(self):
        self.refresh_available_nics()
        nic_values = [n['display'] for n in self.available_nics]
        self.nic_combo['values'] = nic_values
        if nic_values: self.nic_combo.current(0)
        self.update_selected_nic()
        messagebox.showinfo("成功", "系統網路卡清單已更新！")

    def cmd_refresh_outlook_status(self):
        info = self.detect_outlook_type()
        if hasattr(self, 'lbl_outlook_status'):
            self.lbl_outlook_status.config(text=f"偵測到的郵件客戶端: {info['display_name']}")
        messagebox.showinfo(
            "郵件客戶端偵測結果",
            f"目前偵測到的郵件客戶端狀態:\n\n"
            f"【{info['display_name']}】\n\n"
            f"・Classic Outlook (OUTLOOK.EXE) 進程: {'執行中' if info['is_classic_running'] else '未執行'}\n"
            f"・Win32 COM 自動化 API: {'可用' if info['com_available'] else '不可用'}\n"
            f"・發信與簽名檔模式: Standard Classic Outlook COM (保留原生圖文簽名檔)\n"
            f"・備援發信機制 (Direct SMTP / Mailto): 準備就緒"
        )

    # ================= 自動記憶與數據存取核心 =================
    def auto_load_config(self):
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, 'r', encoding='utf-8') as f: data = yaml.safe_load(f)
                if isinstance(data, dict):
                    with self.lock:
                        for ip, val in data.items():
                            ip_str = str(ip).strip()
                            if isinstance(val, dict):
                                name = val.get("name", ip_str)
                                group = val.get("group", "預設群組")
                                floor = val.get("floor", "未指定")
                                enabled = val.get("enabled", True)
                            else:
                                name = str(val).strip()
                                group = "預設群組"
                                floor = "未指定"
                                enabled = True
                            self.targets[ip_str] = {"name": name, "group": group, "floor": floor, "enabled": enabled}
                            self.history[ip_str] = {"times": deque(maxlen=self.history_limit), "latencies": deque(maxlen=self.history_limit)}
                            self.current_status[ip_str] = "等待檢測..."
            except Exception as e: logging.error(f"自動載入設定檔失敗: {e}")
            if hasattr(self, 'update_group_filter_options'): self.update_group_filter_options()
            if hasattr(self, 'tree'): self.update_tree_structure()
            if hasattr(self, 'tiles_frame'): self.rebuild_tiles()
            if hasattr(self, 'cd_frame'): self.rebuild_check_detail_terminals()
            if hasattr(self, 'tree_groups'): self.refresh_group_mgr_treeview()

    def save_config(self, immediate=False):
        """非同步防抖存檔 (300ms 合併連續編輯)，徹底消除大量修改 IP 時的主執行緒磁碟 I/O 阻塞"""
        if immediate:
            if self._save_config_timer is not None:
                try:
                    self.root.after_cancel(self._save_config_timer)
                except Exception:
                    pass
                self._save_config_timer = None
            with self.lock:
                targets_copy = dict(self.targets)
            with self._save_io_lock:
                safe_yaml_dump(targets_copy, self.config_file)
                self._config_dirty = False
            return

        self._config_dirty = True
        def _schedule():
            if self._save_config_timer is not None:
                try:
                    self.root.after_cancel(self._save_config_timer)
                except Exception:
                    pass
            self._save_config_timer = self.root.after(300, self._flush_config_async)

        try:
            self.root.after(0, _schedule)
        except Exception:
            # 非 GUI 測試環境備援同步寫入
            with self.lock:
                targets_copy = dict(self.targets)
            with self._save_io_lock:
                safe_yaml_dump(targets_copy, self.config_file)
                self._config_dirty = False

    def _flush_config_async(self):
        self._save_config_timer = None
        with self.lock:
            targets_copy = dict(self.targets)
        def _worker():
            with self._save_io_lock:
                safe_yaml_dump(targets_copy, self.config_file)
                self._config_dirty = False
        threading.Thread(target=_worker, daemon=True).start()

    def auto_load_app_settings(self):
        """安全載入與備份防護：軟體升級或跨目錄複製時，安全合併既存設定檔，收件人與參數永遠不遺失"""
        target_files = [self.app_settings_file, self.app_settings_file + ".bak"]
        for filepath in target_files:
            if os.path.exists(filepath):
                try:
                    with open(filepath, 'r', encoding='utf-8') as f:
                        data = yaml.safe_load(f)
                    if isinstance(data, dict):
                        for k, v in data.items():
                            if isinstance(v, dict) and k in self.app_settings and isinstance(self.app_settings[k], dict):
                                self.app_settings[k].update(v)
                            elif v is not None:
                                self.app_settings[k] = v
                        logging.info(f"成功安全載入全站設定檔: {filepath}")
                        break
                except Exception as e:
                    logging.error(f"自動載入設定檔 {filepath} 失敗: {e}")

        # 自動校正/升級舊版郵件範本中的簽名檔與敏感資訊
        if 'email_templates' in self.app_settings and isinstance(self.app_settings['email_templates'], dict):
            for t_k, t_v in self.app_settings['email_templates'].items():
                if isinstance(t_v, str):
                    new_v = t_v.replace("{nic_mac}", "").replace(" (MAC: )", "")
                    self.app_settings['email_templates'][t_k] = new_v

    def save_app_settings(self, show_message=True):
        if hasattr(self, 'var_log_path'): self.app_settings['log_path'] = self.var_log_path.get()
        if hasattr(self, 'var_tester'): self.app_settings['tester_name'] = self.var_tester.get()
        if hasattr(self, 'var_report_recip'): self.app_settings['report_recipient'] = self.var_report_recip.get()
        if hasattr(self, 'var_alert_recip'): self.app_settings['alert_recipient'] = self.var_alert_recip.get()
        if hasattr(self, 'var_cc'): self.app_settings['cc_email'] = self.var_cc.get()
        if hasattr(self, 'var_alert_cc'): self.app_settings['alert_cc_email'] = self.var_alert_cc.get()
        if hasattr(self, 'var_report_cc'): self.app_settings['report_cc_email'] = self.var_report_cc.get()
        if hasattr(self, 'var_ping_count'):
            try: self.app_settings['ping_count'] = max(1, int(self.var_ping_count.get()))
            except: pass
        if hasattr(self, 'var_max_workers'):
            try: self.app_settings['max_workers'] = max(1, min(100, int(self.var_max_workers.get())))
            except: pass
        if hasattr(self, 'var_tracert_threshold'):
            try: self.app_settings['tracert_threshold'] = max(10, min(1000, int(self.var_tracert_threshold.get())))
            except: pass
        if hasattr(self, 'var_alert_threshold'):
            try: self.app_settings['alert_threshold'] = max(1, int(self.var_alert_threshold.get()))
            except: pass
        if hasattr(self, 'var_cooldown_minutes'):
            try: self.app_settings['cooldown_minutes'] = max(1, int(self.var_cooldown_minutes.get()))
            except: pass
        
        if hasattr(self, 'var_enable_double_check'): self.app_settings['enable_double_check'] = self.var_enable_double_check.get()
        if hasattr(self, 'var_enable_beep'): self.app_settings['enable_beep'] = self.var_enable_beep.get()
        if hasattr(self, 'var_turbo_mode'): self.app_settings['turbo_mode'] = self.var_turbo_mode.get()

        # 寫入 Email 範本
        if hasattr(self, 'ent_tpl_alert_sub'):
            email_tpls = {
                'alert_subject': self.ent_tpl_alert_sub.get().strip(),
                'alert_body': self.txt_tpl_alert_body.get("1.0", tk.END).strip(),
                'recovery_subject': self.ent_tpl_rec_sub.get().strip(),
                'recovery_body': self.txt_tpl_rec_body.get("1.0", tk.END).strip(),
                'report_subject': self.ent_tpl_rep_sub.get().strip(),
                'report_body': self.txt_tpl_rep_body.get("1.0", tk.END).strip()
            }
            self.app_settings['email_templates'] = email_tpls

        safe_yaml_dump(self.app_settings, self.app_settings_file)
        if show_message: messagebox.showinfo("儲存成功", "平台與 Mail 範本設定已更新並持久化記憶！")
        self.setup_logging()
        if hasattr(self, 'scan_log_files'): self.scan_log_files()
        if hasattr(self, 'update_dashboard'): self.update_dashboard()

    def export_app_settings(self):
        """📦 1-Click 匯出備份全站設定檔 (包含平台參數、網卡、Mail 範本與資產點位)"""
        self.save_app_settings(show_message=False)
        filepath = filedialog.asksaveasfilename(
            title="📦 匯出備份全站設定",
            defaultextension=".yaml",
            initialfile=f"NOC_FullSettings_Backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.yaml",
            filetypes=[("YAML 設定檔", "*.yaml"), ("所有檔案", "*.*")]
        )
        if filepath:
            try:
                with self.lock:
                    targets_copy = dict(self.targets)
                tasks_copy = list(getattr(self, 'scheduled_tasks', []))
                backup_data = {
                    "backup_version": "2.0",
                    "backup_timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "app_settings": self.app_settings,
                    "targets": targets_copy,
                    "scheduled_tasks": tasks_copy
                }
                safe_yaml_dump(backup_data, filepath)
                messagebox.showinfo("匯出成功", f"全站設定與資產節點已成功備份至：\n{filepath}")
            except Exception as e:
                messagebox.showerror("匯出失敗", f"匯出設定檔時發生錯誤: {e}")

    def import_app_settings(self):
        """📥 1-Click 匯入還原全站設定檔 (安全深度合併)"""
        filepath = filedialog.askopenfilename(
            title="📥 匯入還原全站設定",
            filetypes=[("YAML 設定檔", "*.yaml"), ("所有檔案", "*.*")]
        )
        if not filepath:
            return
        if not messagebox.askyesno("確認還原", "確定要匯入此設定檔嗎？現有平台設定將會被安全還原與合併。"):
            return

        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                data = yaml.safe_load(f)

            if not isinstance(data, dict):
                messagebox.showerror("錯誤", "不合法的設定檔格式！")
                return

            if "app_settings" in data and isinstance(data["app_settings"], dict):
                settings_dict = data["app_settings"]
                if "targets" in data and isinstance(data["targets"], dict):
                    with self.lock:
                        for ip, val in data["targets"].items():
                            ip_str = str(ip).strip()
                            if isinstance(val, dict):
                                self.targets[ip_str] = val
                            else:
                                self.targets[ip_str] = {"name": str(val).strip(), "group": "預設群組", "floor": "未指定", "enabled": True}
                    self.save_config()
                if "scheduled_tasks" in data and isinstance(data["scheduled_tasks"], list):
                    self.scheduled_tasks = data["scheduled_tasks"]
                    if hasattr(self, 'save_scheduled_tasks'):
                        self.save_scheduled_tasks()
            else:
                settings_dict = data

            # 安全合併 app_settings
            for k, v in settings_dict.items():
                if isinstance(v, dict) and k in self.app_settings and isinstance(self.app_settings[k], dict):
                    self.app_settings[k].update(v)
                elif v is not None:
                    self.app_settings[k] = v

            # 同步所有 Tkinter 變數
            if hasattr(self, 'var_log_path'): self.var_log_path.set(self.app_settings.get('log_path', ''))
            if hasattr(self, 'var_tester'): self.var_tester.set(self.app_settings.get('tester_name', ''))
            if hasattr(self, 'var_report_recip'): self.var_report_recip.set(self.app_settings.get('report_recipient', ''))
            if hasattr(self, 'var_alert_recip'): self.var_alert_recip.set(self.app_settings.get('alert_recipient', ''))
            if hasattr(self, 'var_cc'): self.var_cc.set(self.app_settings.get('cc_email', ''))
            if hasattr(self, 'var_alert_cc'): self.var_alert_cc.set(self.app_settings.get('alert_cc_email', self.app_settings.get('cc_email', '')))
            if hasattr(self, 'var_report_cc'): self.var_report_cc.set(self.app_settings.get('report_cc_email', self.app_settings.get('cc_email', '')))
            if hasattr(self, 'var_ping_count'): self.var_ping_count.set(self.app_settings.get('ping_count', 1))
            if hasattr(self, 'var_max_workers'): self.var_max_workers.set(self.app_settings.get('max_workers', 50))
            if hasattr(self, 'var_tracert_threshold'): self.var_tracert_threshold.set(self.app_settings.get('tracert_threshold', 60))
            if hasattr(self, 'var_alert_threshold'): self.var_alert_threshold.set(self.app_settings.get('alert_threshold', 3))
            if hasattr(self, 'var_cooldown_minutes'): self.var_cooldown_minutes.set(self.app_settings.get('cooldown_minutes', 10))
            if hasattr(self, 'var_enable_double_check'): self.var_enable_double_check.set(self.app_settings.get('enable_double_check', True))
            if hasattr(self, 'var_enable_beep'): self.var_enable_beep.set(self.app_settings.get('enable_beep', True))
            if hasattr(self, 'var_turbo_mode'): self.var_turbo_mode.set(self.app_settings.get('turbo_mode', True))

            # Email 範本 GUI 更新
            tpls = self.app_settings.get('email_templates', {})
            if hasattr(self, 'ent_tpl_alert_sub') and 'alert_subject' in tpls:
                self.ent_tpl_alert_sub.delete(0, tk.END)
                self.ent_tpl_alert_sub.insert(0, tpls['alert_subject'])
            if hasattr(self, 'txt_tpl_alert_body') and 'alert_body' in tpls:
                self.txt_tpl_alert_body.delete("1.0", tk.END)
                self.txt_tpl_alert_body.insert(tk.END, tpls['alert_body'])
            if hasattr(self, 'ent_tpl_rec_sub') and 'recovery_subject' in tpls:
                self.ent_tpl_rec_sub.delete(0, tk.END)
                self.ent_tpl_rec_sub.insert(0, tpls['recovery_subject'])
            if hasattr(self, 'txt_tpl_rec_body') and 'recovery_body' in tpls:
                self.txt_tpl_rec_body.delete("1.0", tk.END)
                self.txt_tpl_rec_body.insert(tk.END, tpls['recovery_body'])
            if hasattr(self, 'ent_tpl_rep_sub') and 'report_subject' in tpls:
                self.ent_tpl_rep_sub.delete(0, tk.END)
                self.ent_tpl_rep_sub.insert(0, tpls['report_subject'])
            if hasattr(self, 'txt_tpl_rep_body') and 'report_body' in tpls:
                self.txt_tpl_rep_body.delete("1.0", tk.END)
                self.txt_tpl_rep_body.insert(tk.END, tpls['report_body'])

            # 寫入 app_settings.yaml 與備份檔
            safe_yaml_dump(self.app_settings, self.app_settings_file)

            # 更新 UI
            if hasattr(self, 'update_group_filter_options'): self.update_group_filter_options()
            if hasattr(self, 'update_tree_structure'): self.update_tree_structure()
            if hasattr(self, 'rebuild_tiles'): self.rebuild_tiles()
            if hasattr(self, 'rebuild_check_detail_terminals'): self.rebuild_check_detail_terminals()
            if hasattr(self, 'refresh_group_mgr_treeview'): self.refresh_group_mgr_treeview()
            if hasattr(self, 'update_dashboard'): self.update_dashboard()

            messagebox.showinfo("還原成功", "全站設定已成功匯入還原！")
        except Exception as e:
            messagebox.showerror("還原失敗", f"匯入設定檔時發生錯誤: {e}")

    def export_yaml(self):
        filepath = filedialog.asksaveasfilename(defaultextension=".yaml", filetypes=[("YAML", "*.yaml")])
        if filepath:
            with self.lock: targets_copy = dict(self.targets)
            with open(filepath, 'w', encoding='utf-8') as f: yaml.dump(targets_copy, f, allow_unicode=True)

    def change_interval(self, event=None): self.scan_interval = int(self.interval_var.get().replace(" 秒", ""))

    def add_ip(self):
        ip = self.entry_add_ip.get().strip()
        if not ip:
            messagebox.showwarning("提示", "請輸入 IP 位址！")
            return
            
        name = self.entry_add_name.get().strip()
        group = self.combo_add_group.get().strip() or "預設群組"
        floor = self.combo_add_floor.get().strip() or "未指定"
        
        if ',' in ip and not name:
            parts = [p.strip() for p in ip.split(',')]
            ip = parts[0]
            name = parts[1] if len(parts) > 1 else ip
            group = parts[2] if len(parts) > 2 else group
            floor = parts[3] if len(parts) > 3 else floor
            
        if not name:
            name = ip

        with self.lock:
            exists = ip in self.targets

        if exists:
            messagebox.showwarning("提示", f"IP 位址 {ip} 已存在於監控清單中！")
            return

        with self.lock:
            self.targets[ip] = {"name": name, "group": group, "floor": floor, "enabled": True}
            self.history[ip] = {"times": deque(maxlen=self.history_limit), "latencies": deque(maxlen=self.history_limit)}
            self.current_status[ip] = "等待檢測..."

        self.entry_add_ip.delete(0, tk.END)
        self.entry_add_name.delete(0, tk.END)

        self.save_config()
        self.update_group_filter_options()
        self.update_tree_structure()
        self.rebuild_tiles()
        self.rebuild_check_detail_terminals()
        self.refresh_group_mgr_treeview()
        self.update_dashboard()

    def delete_ip(self):
        if selected := self.tree.selection():
            ip_vals = [self.tree.item(s, "values")[0] for s in selected]
            with self.lock:
                for ip_val in ip_vals:
                    self.targets.pop(ip_val, None)
                    self.history.pop(ip_val, None)
                    self.current_status.pop(ip_val, None)
                    self.fail_counters.pop(ip_val, None)
                    self.alert_cooldowns.pop(ip_val, None)
                    self.analyzing_nodes.discard(ip_val)
                    self.alerted_nodes.discard(ip_val)
            self.save_config()
            self.update_group_filter_options()
            self.update_tree_structure()
            self.rebuild_tiles()
            self.rebuild_check_detail_terminals()
            self.refresh_group_mgr_treeview()

    def toggle_enable_ip(self):
        selected = self.tree.selection()
        if not selected: return
        ip_vals = [self.tree.item(s, "values")[0] for s in selected]
        with self.lock:
            for ip_val in ip_vals:
                if ip_val in self.targets:
                    current_state = self.targets[ip_val]['enabled']
                    self.targets[ip_val]['enabled'] = not current_state
                    if not current_state: self.current_status[ip_val] = "已停用"
        self.save_config()
        self.update_tree_structure()
        self.rebuild_tiles()
        self.rebuild_check_detail_terminals()
        self.update_dashboard()

    def toggle_mute_ip(self):
        """批次切換選取節點的「維護靜音模式」(持續 Ping 監控，但暫停寄告警信)"""
        selected = self.tree.selection()
        if not selected:
            self._show_qedit_toast("⚠️ 請先選取要靜音／解除靜音的節點", color="#FBBF24")
            return
        ip_vals = [self.tree.item(s, "values")[0] for s in selected]
        muted_on = 0
        muted_off = 0
        with self.lock:
            for ip_val in ip_vals:
                if ip_val in self.targets:
                    cur_m = bool(self.targets[ip_val].get('muted', False))
                    self.targets[ip_val]['muted'] = not cur_m
                    if not cur_m:
                        muted_on += 1
                    else:
                        muted_off += 1
        self.save_config()
        self.update_tree_structure()
        self._show_qedit_toast(f"🔇 已更新靜音狀態：開啟靜音 {muted_on} 筆 / 解除靜音 {muted_off} 筆", color="#FCD34D")

    def bulk_edit_nodes_dialog(self):
        """多選節點批次修改資產群組與樓層標籤"""
        selected = self.tree.selection()
        if not selected:
            self._show_qedit_toast("⚠️ 請先在表格中多選 (Ctrl/Shift) 要批次修改的節點", color="#FBBF24")
            return
        ip_vals = [self.tree.item(s, "values")[0] for s in selected]

        dlg = tk.Toplevel(self.root)
        dlg.title(f"📦 批次修改群組 / 樓層 (已選 {len(ip_vals)} 個節點)")
        dlg.geometry("430x250")
        dlg.resizable(False, False)
        dlg.configure(bg="#0B0F19")
        dlg.transient(self.root)
        dlg.grab_set()
        apply_app_icon(dlg)
        center_window_on_parent(dlg, self.root, 430, 250)

        tk.Label(dlg, text=f" 📦 批次修改已選取之 {len(ip_vals)} 個設備 ", font=("芫荽", 13, "bold"), bg="#161E2E", fg="#38BDF8", pady=10).pack(fill="x")
        frm = tk.Frame(dlg, bg="#161E2E", padx=20, pady=12)
        frm.pack(fill="both", expand=True, padx=12, pady=10)

        tk.Label(frm, text="（留空代表保持原值不變更）", font=("芫荽", 10), bg="#161E2E", fg="#9CA3AF").pack(anchor="w", pady=(0, 8))

        r1 = tk.Frame(frm, bg="#161E2E")
        r1.pack(fill="x", pady=5)
        tk.Label(r1, text="新資產群組:", font=("芫荽", 11), bg="#161E2E", fg="#F3F4F6", width=11, anchor="e").pack(side="left")
        cb_grp = ttk.Combobox(r1, values=[""] + self.get_existing_groups(), font=("芫荽", 11))
        cb_grp.pack(side="left", fill="x", expand=True, padx=(6, 0))

        r2 = tk.Frame(frm, bg="#161E2E")
        r2.pack(fill="x", pady=5)
        tk.Label(r2, text="新樓層標籤:", font=("芫荽", 11), bg="#161E2E", fg="#F3F4F6", width=11, anchor="e").pack(side="left")
        cb_flr = ttk.Combobox(r2, values=[""] + self.get_existing_floors(), font=("芫荽", 11))
        cb_flr.pack(side="left", fill="x", expand=True, padx=(6, 0))

        def _apply_bulk():
            new_g = cb_grp.get().strip()
            new_f = cb_flr.get().strip()
            if not new_g and not new_f:
                dlg.destroy()
                return
            with self.lock:
                for ip_v in ip_vals:
                    if ip_v in self.targets:
                        if new_g: self.targets[ip_v]['group'] = new_g
                        if new_f: self.targets[ip_v]['floor'] = new_f
            self.save_config()
            self.update_group_filter_options()
            self.update_tree_structure()
            self._dirty_tabs['status'] = True
            self._dirty_tabs['check_detail'] = True
            self._dirty_tabs['groups'] = True
            dlg.destroy()
            self._show_qedit_toast(f"✅ 已批次更新 {len(ip_vals)} 個節點！", color="#34D399")

        btns = tk.Frame(frm, bg="#161E2E")
        btns.pack(pady=(12, 0))
        ttk.Button(btns, text="💾 套用變更", style="TestSub.TButton", command=_apply_bulk).pack(side="left", padx=6)
        ttk.Button(btns, text="取消", style="StopSub.TButton", command=dlg.destroy).pack(side="left", padx=6)

    def update_tree_structure(self):
        if not hasattr(self, 'tree'): return
        for item in self.tree.get_children(): self.tree.delete(item)
        with self.lock:
            targets_copy = dict(self.targets)
            status_copy = dict(self.current_status)
            history_copy = dict(self.history)

        q = self.var_node_search.get().strip().lower() if hasattr(self, 'var_node_search') else ""
        g_flt = self.var_node_group_filter.get() if hasattr(self, 'var_node_group_filter') else "全部群組"
        f_flt = self.var_node_floor_filter.get() if hasattr(self, 'var_node_floor_filter') else "全部樓層"

        shown = 0
        total = len(targets_copy)
        for ip, data in targets_copy.items():
            name = data['name']
            group = data.get('group', '預設群組')
            floor = data.get('floor', '未指定')
            enabled = data['enabled']
            muted = bool(data.get('muted', False))

            if g_flt and g_flt != "全部群組" and group != g_flt:
                continue
            if f_flt and f_flt != "全部樓層" and floor != f_flt:
                continue
            if q and (q not in ip.lower() and q not in str(name).lower() and q not in str(group).lower() and q not in str(floor).lower()):
                continue

            status = status_copy.get(ip, "等待檢測...")
            if not enabled:
                tag, en_text, lat_text, stat_text = 'disabled', "停用", "-", "已停用"
            else:
                en_text = "🔇 靜音" if muted else "啟用"
                tag = 'muted' if muted else ('offline' if status in ['斷線', 'FAIL'] else 'online')
                latencies = history_copy.get(ip, {}).get("latencies", []) if isinstance(history_copy.get(ip), dict) else []
                lat_text = "等待..." if not latencies else f"{latencies[-1]} ms"
                stat_text = "FAIL" if status in ['斷線', 'FAIL'] else ("PASS" if status in ['正常', 'PASS'] else status)
            self.tree.insert("", "end", iid=ip, values=(ip, name, group, floor, en_text, lat_text, stat_text), tags=(tag,))
            shown += 1

        if hasattr(self, 'lbl_node_count'):
            if shown == total:
                self.lbl_node_count.config(text=f"共 {total} 筆")
            else:
                self.lbl_node_count.config(text=f"顯示 {shown} / {total} 筆")

        # 若使用者先前有進行欄位排序，自動重新套用排序，避免新增/刪除節點後重置排序狀態
        if getattr(self, 'current_sort_col', None):
            try:
                self.sort_treeview(self.current_sort_col, getattr(self, 'current_sort_reverse', False))
            except Exception:
                pass

    # ================= 核心監控迴圈 (支援自訂 Ping次數 與 併發Thread數) =================
    def ping_loop(self):
        while True:
            with self.lock:
                enabled_ips = [ip for ip, d in self.targets.items() if d['enabled']]
                targets_copy = dict(self.targets)
                is_monitoring = self.monitoring
                
            if not is_monitoring or not enabled_ips:
                time.sleep(self.scan_interval)
                continue
            
            local_gw = self.app_settings.get('selected_nic_gateway')
            if not local_gw or local_gw in ["未設定", "未知"]: local_gw = "8.8.8.8"
            
            local_alive = self.get_latency_via_ping(local_gw, count=1)
            if local_alive is None:
                local_alive_backup = self.get_latency_via_ping("1.1.1.1", count=1)
                if local_alive_backup is None:
                    with self.lock:
                        self.monitoring = False
                    self.monitor_logger.critical("【緊急防護】偵測到本機網路卡中斷（可能拔除網路線）。已自動停止背景監控，防止發送大批告警郵件！")
                    self.root.after(0, lambda: self.update_monitoring_status_badge("狀態: 本機網路中斷", is_online=False))
                    self.root.after(0, lambda: messagebox.showwarning(
                        "⚠️ 本機網路線拔除 / 斷網警報",
                        "偵測到本機網路已中斷（可能已拔除網路線或 Wi-Fi 斷開）！\n\n"
                        "🛡️ 為防止發送大批誤報告警信件，背景持續監控已自動為您【暫停】。\n"
                        "請在接回網路線後，手動點擊『啟動持續監控』恢復監控。"
                    ))
                    
                    threading.Thread(target=self.auto_reconnect_listener, daemon=True).start()
                    time.sleep(self.scan_interval)
                    continue

            results = {}
            current_time = time.strftime("%H:%M:%S")
            workers = self.get_dynamic_max_workers(len(enabled_ips))
            ping_c = self.app_settings.get('ping_count', 1)
            alert_thresh = self.app_settings.get('alert_threshold', 3)
            
            last_dash_update = time.time()

            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
                future_to_ip = {}
                for ip in enabled_ips:
                    h_name = targets_copy.get(ip, {}).get('name', ip)
                    future_to_ip[executor.submit(self.get_latency_via_ping, ip, ping_c, h_name)] = ip
                    time.sleep(0.035)  # ⚡ 30~35ms 滑動微間隔平滑派發，徹底消除網路突發與誤報失準
                    
                for future in concurrent.futures.as_completed(future_to_ip):
                    ip = future_to_ip[future]
                    lat = future.result()
                    
                    with self.lock:
                        self.total_pings_sent += 1
                        if lat is None: self.total_pings_failed += 1

                        if ip in self.history:
                            self.history[ip]["times"].append(current_time)
                            self.history[ip]["latencies"].append(lat if lat else 0)
                        
                        if lat is None:
                            self.fail_counters[ip] = self.fail_counters.get(ip, 0) + 1
                            status = "FAIL"
                        else:
                            self.fail_counters[ip] = 0
                            status = "PASS"

                        old_status = self.current_status.get(ip, "等待檢測...")
                        self.current_status[ip] = status
                        fail_cnt = self.fail_counters[ip]
                        is_analyzing = ip in self.analyzing_nodes
                        if status == "FAIL" and fail_cnt >= alert_thresh and not is_analyzing:
                            self.analyzing_nodes.add(ip)
                            trigger_autopsy = True
                        else:
                            trigger_autopsy = False

                        is_alerted = ip in self.alerted_nodes
                        status_flipped = (old_status in ["斷線", "FAIL"]) != (status in ["斷線", "FAIL"])
                        if status == "PASS" and old_status in ["斷線", "FAIL"]:
                            self.analyzing_nodes.discard(ip)
                            self.alert_backoff_counts.pop(ip, None)
                            if is_alerted:
                                self.alerted_nodes.remove(ip)
                                self.alert_cooldowns.pop(ip, None)
                                trigger_recovery = True
                            else:
                                trigger_recovery = False
                        else:
                            trigger_recovery = False

                        # 若大範圍斷線風暴已解除 (離線數 < 5)，自動重置風暴累進次數
                        if self.storm_alert_active and status == "PASS":
                            cur_fails = sum(1 for v in self.current_status.values() if v in ["斷線", "FAIL"])
                            if cur_fails < 5:
                                self.storm_alert_active = False
                                self.storm_alert_count = 0
                                self.storm_alert_last_time = 0

                    name = targets_copy.get(ip, {}).get('name', ip)

                    if trigger_autopsy:
                        threading.Thread(target=self.run_autopsy_and_alert, args=(ip, name), daemon=True).start()
                    
                    if trigger_recovery:
                        self.monitor_logger.info(f"✅ [設備復原] Hostname: {name} - 延遲 {lat}ms")
                        threading.Thread(target=self.send_recovery_email, args=(ip, name, lat), daemon=True).start()

                    # ⚡ 即時 O(1) 增量更新 GUI (僅刷新單一節點，徹底消滅 O(N^2) 重繪風暴)
                    self.root.after(0, self.update_status_gui, ip, f"{lat} ms" if lat else "Timeout", status, status_flipped)
                    
                    # 🛡️ 戰情儀表板節流防抖刷新 (每 0.6 秒最多更新一次圖表，保證極致流暢)
                    now_t = time.time()
                    if now_t - last_dash_update > 0.6:
                        last_dash_update = now_t
                        if hasattr(self, 'update_dashboard'): self.root.after(0, self.update_dashboard)
            
            if hasattr(self, 'update_charts'): self.root.after(0, self.update_charts)
            if hasattr(self, 'update_dashboard'): self.root.after(0, self.update_dashboard)
            
            time.sleep(self.scan_interval)

    def auto_reconnect_listener(self):
        """背景網路卡重連偵測器"""
        while not self.monitoring:
            time.sleep(8)
            local_gw = self.app_settings.get('selected_nic_gateway') or "8.8.8.8"
            if self.get_latency_via_ping(local_gw, count=1) is not None:
                self.monitor_logger.info("【網路重連】偵測到本機網路已恢復通暢！")
                self.root.after(0, lambda: self.update_monitoring_status_badge("狀態: 網路已恢復 (點擊啟動)", is_online=True))
                break

    def get_latency_via_ping(self, target, count=None, name=None):
        if count is None:
            count = self.app_settings.get('ping_count', 1)
        count = max(1, count)
        
        valid_latencies = []
        timeout_ms = 800 if (count == 1 and self.app_settings.get('turbo_mode', True)) else 1000
        now_time = datetime.now().strftime("%H:%M:%S")
        host_label = name if name else target

        # 優先採用 Windows Kernel-Level ICMP 引擎 (0 行程開銷、無假高延遲、微秒級真實精準度)
        if _HAS_WIN_ICMP:
            try:
                target_ip = socket.gethostbyname(target)
            except Exception:
                target_ip = target

            for ping_idx in range(1, count + 1):
                rtt, stat = native_win_icmp_ping(target_ip, timeout_ms=timeout_ms)
                if rtt is not None:
                    valid_latencies.append(rtt)
                    msg = f"[{now_time}] Hostname: {host_label} | [PASS] 第 {ping_idx}/{count} 次 Ping - 延遲: {rtt} ms"
                    self.root.after(0, lambda t=target, m_txt=msg: self.append_to_cd_terminal(t, m_txt, "normal"))
                else:
                    msg = f"[{now_time}] ❌ Hostname: {host_label} | [FAIL] 第 {ping_idx}/{count} 次 Ping - 要求等候逾時"
                    self.root.after(0, lambda t=target, m_txt=msg: self.append_to_cd_terminal(t, m_txt, "error"))
                if count > 1 and ping_idx < count:
                    time.sleep(0.05)

            if valid_latencies:
                return int(sum(valid_latencies) / len(valid_latencies))
            return None

        # 備援機制：標準 subprocess ping.exe
        try:
            cmd = ["ping", "-n", str(count), "-w", str(timeout_ms), target]
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW 
            proc = subprocess.run(cmd, capture_output=True, text=True, errors='replace', startupinfo=startupinfo)
            output = proc.stdout or ""
            
            lines = [l.strip() for l in output.splitlines() if l.strip()]
            ping_idx = 0
            for line in lines:
                m = re.search(r"(?:時間|时间|time)\s*[=<]\s*(\d+)\s*ms", line)
                if m:
                    ping_idx += 1
                    lat_v = int(m.group(1))
                    valid_latencies.append(lat_v)
                    msg = f"[{now_time}] Hostname: {host_label} | [PASS] 第 {ping_idx}/{count} 次 Ping - 延遲: {lat_v} ms"
                    self.root.after(0, lambda t=target, m_txt=msg: self.append_to_cd_terminal(t, m_txt, "normal"))
                elif "time<1ms" in line or "時間<1ms" in line or "时间<1ms" in line:
                    ping_idx += 1
                    valid_latencies.append(1)
                    msg = f"[{now_time}] Hostname: {host_label} | [PASS] 第 {ping_idx}/{count} 次 Ping - 延遲: 1 ms"
                    self.root.after(0, lambda t=target, m_txt=msg: self.append_to_cd_terminal(t, m_txt, "normal"))
                elif ("逾時" in line or "timed out" in line or "無法到達" in line or "無法連線" in line or "unreachable" in line) and ping_idx < count:
                    ping_idx += 1
                    msg = f"[{now_time}] ❌ Hostname: {host_label} | [FAIL] 第 {ping_idx}/{count} 次 Ping - 要求等候逾時"
                    self.root.after(0, lambda t=target, m_txt=msg: self.append_to_cd_terminal(t, m_txt, "error"))

            if not valid_latencies and ping_idx == 0:
                for i in range(1, count + 1):
                    msg = f"[{now_time}] ❌ Hostname: {host_label} | [FAIL] 第 {i}/{count} 次 Ping - 要求等候逾時"
                    self.root.after(0, lambda t=target, m_txt=msg: self.append_to_cd_terminal(t, m_txt, "error"))

            if valid_latencies:
                return int(sum(valid_latencies) / len(valid_latencies))
            return None
        except Exception:
            for i in range(1, count + 1):
                msg = f"[{now_time}] ❌ Hostname: {host_label} | [FAIL] 第 {i}/{count} 次 Ping - 檢測例外"
                self.root.after(0, lambda t=target, m_txt=msg: self.append_to_cd_terminal(t, m_txt, "error"))
            return None

    def update_status_gui(self, ip, latency_str, status, status_flipped=False):
        with self.lock:
            target_info = self.targets.get(ip)
            if not target_info:
                return
            name = target_info.get('name', ip)
            group = target_info.get('group', '預設群組')
            floor = target_info.get('floor', '未指定')
            enabled = target_info.get('enabled', True)
            muted = bool(target_info.get('muted', False))
            threshold = self.app_settings.get('tracert_threshold', 60)
            lats = self.history.get(ip, {}).get("latencies", [])
            lat_val = lats[-1] if lats else 0

        is_fail = status in ['斷線', 'FAIL']
        en_text = "停用" if not enabled else ("🔇 靜音" if muted else "啟用")
        tag = 'disabled' if not enabled else ('muted' if muted else ('offline' if is_fail else 'online'))

        # 1. O(1) 單列更新節點管理表格
        if hasattr(self, 'tree') and self.tree.exists(ip):
            self.tree.item(ip, values=(ip, name, group, floor, en_text, latency_str, status), tags=(tag,))

        # 2. 節流更新頂部斷線警示橫幅 (狀態翻轉立即更新，否則每 0.5 秒最多更新一次)
        now_t = time.time()
        if status_flipped or (now_t - getattr(self, '_last_banner_update', 0.0) >= 0.5):
            self._last_banner_update = now_t
            self.update_alert_banner()

        # 3. 僅在「服務連線狀態」分頁可見時才進行 O(1) 單列 / 單卡片增量更新
        if hasattr(self, 'tab_status') and not self._is_tab_visible(self.tab_status):
            if status_flipped:
                self._dirty_tabs['status'] = True
            return

        if status_flipped and getattr(self, 'show_only_offline', False):
            self.rebuild_tiles(force=True)
            return

        if hasattr(self, 'status_tree') and hasattr(self, 'status_tree_frame') and self.status_tree_frame.winfo_viewable():
            if self.status_tree.exists(ip):
                stat_text = "FAIL" if is_fail else ("PASS" if status in ['正常', 'PASS'] else status)
                self.status_tree.item(ip, values=(ip, name, group, floor, latency_str, stat_text), tags=(tag,))
        elif ip in self.tiles:
            tile = self.tiles[ip]
            col_setting = getattr(self, 'var_tiles_cols', None)
            col_val = col_setting.get() if col_setting else "一列 4 格"
            max_len = 24 if "4 格" in col_val else (16 if "6 格" in col_val else (8 if "12 格" in col_val else 12))
            display_name = name if len(name) <= max_len else name[:max_len-2] + ".."
            if not enabled:
                bg, fg, txt = "#1F2937", "#6B7280", "已停用"
                tile['border'].config(bg=self.color_accent if ip == self.selected_ip else self.panel_color, bd=2)
            elif is_fail:
                bg, fg, txt = "#450A0A", "#FFFFFF", "🚨 FAIL"
                tile['border'].config(bg="#38BDF8" if ip == self.selected_ip else "#DC2626", bd=3)
            elif status in ["正常", "PASS"]:
                bg = "#78350F" if lat_val > threshold else "#064E3B"
                fg = "#FDE68A" if lat_val > threshold else "#A7F3D0"
                txt = f"{lat_val}ms"
                tile['border'].config(bg="#38BDF8" if ip == self.selected_ip else self.panel_color, bd=2)
            else:
                bg, fg, txt = "#1F2937", "#9CA3AF", "..."
                tile['border'].config(bg="#38BDF8" if ip == self.selected_ip else self.panel_color, bd=2)
            tile['button'].config(text=f"{display_name}\n{txt}", bg=bg, fg=fg)

    def cmd_check_now(self):
        """點擊發動全廠巡檢：彈出進度儀表視窗"""
        with self.lock: enabled_ips = [ip for ip, d in self.targets.items() if d['enabled']]
        if not enabled_ips:
            messagebox.showwarning("警告", "沒有設定或啟用任何測試節點！")
            return
        
        FullScanProgressWindow(self.root, self, enabled_ips)

    def cmd_send_report(self):
        with self.lock:
            enabled_ips = [ip for ip, d in self.targets.items() if d['enabled']]
            targets_copy = dict(self.targets)
            status_copy = dict(self.current_status)
            history_copy = dict(self.history)
            
        if not enabled_ips:
            messagebox.showwarning("警告", "沒有啟用任何測試節點！")
            return
        tester = self.app_settings.get('tester_name', '未設定')
        nic_name = self.app_settings.get('selected_nic_name', '預設網卡')
        nic_mac = self.app_settings.get('selected_nic_mac', '未知')
        now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        csv_rows = []
        fail_count, warn_count = 0, 0
        threshold = self.app_settings.get('tracert_threshold', 60)
        
        for ip in enabled_ips:
            name = targets_copy.get(ip, {}).get('name', ip)
            group = targets_copy.get(ip, {}).get('group', '預設群組')
            floor = targets_copy.get(ip, {}).get('floor', '未指定')
            status = status_copy.get(ip, "未知")
            
            clean_name = sanitize_hostname(name)
            if status in ["斷線", "FAIL"]:
                csv_rows.append([clean_name, group, floor, "FAIL", "Timeout", now_str])
                fail_count += 1
            else:
                lat = history_copy[ip]["latencies"][-1] if ip in history_copy and history_copy[ip]["latencies"] else 0
                if lat > threshold:
                    warn_count += 1
                csv_rows.append([clean_name, group, floor, "PASS", f"{lat}", now_str])

        xlsx_path, csv_log_path, _ = self.generate_single_test_report_files(csv_rows)

        context = {
            'tester': tester,
            'time': now_str,
            'total_count': len(enabled_ips),
            'normal_count': len(enabled_ips) - fail_count - warn_count,
            'warn_count': warn_count,
            'offline_count': fail_count,
            'nic_name': nic_name,
            'nic_mac': nic_mac
        }
        subject, body = self.render_email_content('report', context)
        
        report_recipient = self.app_settings.get('report_recipient', '').strip()
        self.dispatch_email(report_recipient, subject, body, xlsx_path or csv_log_path, is_report=True)

    def cmd_abort_test(self): 
        self.monitoring = False
        self.update_monitoring_status_badge("狀態: 已就緒 (點擊啟動)", is_online=False)
        DarkMessageBox(self.root, "中斷測試", "已暫停長時背景網路巡檢。", mode="info")

    def cmd_start_auto(self): 
        self.monitoring = True
        self.update_monitoring_status_badge("狀態: 輪詢中", is_online=True)
        DarkMessageBox(self.root, "啟動測試", "長時背景網路巡檢已啟動。", mode="info")

    def cmd_stop_auto(self): 
        self.cmd_abort_test()

if __name__ == "__main__":
    os.chdir(get_app_dir())
    import traceback
    
    if sys.stdout is None:
        sys.stdout = open(os.devnull, 'w', encoding='utf-8')
    if sys.stderr is None:
        sys.stderr = open(os.devnull, 'w', encoding='utf-8')

    def custom_tk_exception_handler(*args):
        if len(args) == 4:
            _, exc_type, exc_value, exc_traceback = args
        elif len(args) >= 3:
            exc_type, exc_value, exc_traceback = args[:3]
        else:
            return
        err = "".join(traceback.format_exception(exc_type, exc_value, exc_traceback))
        app_dir = get_app_dir()
        crash_log = os.path.join(app_dir, "crash_startup_error.log")
        try:
            with open(crash_log, "a", encoding="utf-8") as f:
                f.write(f"=== Tkinter Callback Exception [{datetime.now()}] ===\n{err}\n")
        except Exception:
            pass

    def custom_thread_exception_handler(args):
        err = "".join(traceback.format_exception(args.exc_type, args.exc_value, args.exc_traceback))
        app_dir = get_app_dir()
        crash_log = os.path.join(app_dir, "crash_startup_error.log")
        try:
            with open(crash_log, "a", encoding="utf-8") as f:
                f.write(f"=== Thread Exception [{datetime.now()}] ===\n{err}\n")
        except Exception:
            pass

    tk.Tk.report_callback_exception = custom_tk_exception_handler
    threading.excepthook = custom_thread_exception_handler

    try:
        import ctypes
        # 🛡️ 單一執行個體防呆鎖 (Single-Instance Mutex)，防止重複開啟造成 config.yaml 互蓋與重複寄信
        _single_instance_mutex = None
        if sys.platform.startswith("win"):
            _single_instance_mutex = ctypes.windll.kernel32.CreateMutexW(
                None, False, "Global\\Enterprise_NOC_Network_Monitor_SingleInstance_Mutex"
            )
            if ctypes.windll.kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
                ctypes.windll.user32.MessageBoxW(
                    0,
                    "偵測到「Enterprise NOC Network Monitor - 網路維運與自動化巡檢系統」已在執行中！\n\n為避免重複寄送告警信件與設定檔寫入衝突，已自動阻止重複開啟。\n請直接切換回已開啟的程式視窗。",
                    "NOC Monitor 已在執行中",
                    0x30
                )
                sys.exit(0)

        myappid = 'enterprise.noc.network.monitor.suite.v2'
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(myappid)
        
        # 啟用 Windows Per-Monitor DPI-Awareness (V2 -> V1 -> System)，防止筆電 125%/150% 縮放時文字模糊或視窗過大溢出
        if sys.platform.startswith("win"):
            try:
                ctypes.windll.shcore.SetProcessDpiAwareness(2)
            except Exception:
                try:
                    ctypes.windll.shcore.SetProcessDpiAwareness(1)
                except Exception:
                    ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass

    try:
        root = tk.Tk()
        apply_app_icon(root)
        app = NetworkMonitorApp(root)
        root.deiconify()
        root.lift()
        root.focus_force()
        root.mainloop()
    except Exception as e:
        err_msg = traceback.format_exc()
        app_dir = get_app_dir()
        crash_log = os.path.join(app_dir, "crash_startup_error.log")
        try:
            with open(crash_log, "w", encoding="utf-8") as f:
                f.write("=== 系統啟動崩潰日誌 ===\n")
                f.write(f"時間: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(err_msg)
        except: pass
        
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, f"程式啟動發生異常！\n\n錯誤原因:\n{str(e)}\n\n詳細日誌已儲存至:\ncrash_startup_error.log", "NOC Monitor 啟動失敗", 0x10)
        except: pass
