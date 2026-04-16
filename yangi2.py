import sys
import os
import time
import subprocess
from collections import defaultdict
from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QHBoxLayout, QPushButton, QTableWidget, QListWidget,
                             QTableWidgetItem, QLabel, QHeaderView, QLineEdit, QMessageBox, QSplitter)
from PyQt6.QtCore import QThread, pyqtSignal, Qt
from scapy.all import sniff, IP, TCP, UDP, ICMP

# 1. Asinxron Sniffer Oqimi (Yaxshilangan)
class SnifferThread(QThread):
    packet_detected = pyqtSignal(dict)

    def __init__(self):
        super().__init__()
        self.running = False
        # IPlar faolligini saqlash uchun lug'at
        self.ip_tracker = defaultdict(lambda: {"count": 0, "first_seen": time.time(), "syn_count": 0})
        self.last_ui_update = time.time() # GUI qotib qolmasligi uchun

    def run(self):
        self.running = True
        sniff(prn=self.process_packet, store=0, stop_filter=self.should_stop)

    def stop(self):
        self.running = False

    def should_stop(self, pkt):
        return not self.running

    def process_packet(self, pkt):
        if pkt.haslayer(IP):
            ip_src = pkt[IP].src
            ip_dst = pkt[IP].dst
            size = len(pkt)
            protocol = "Other"
            status = "Normal"
            
            # --- 1. IP chastotasini tahlil qilish (DDoS va Scan aniqlash) ---
            current_time = time.time()
            tracker = self.ip_tracker[ip_src]
            tracker["count"] += 1
            
            # Vaqt intervalini tekshirish (1 soniya ichidagi oqim)
            time_diff = current_time - tracker["first_seen"]
            if time_diff > 1.0:
                # 1 soniya o'tgach, hisoblagichlarni nolga tushiramiz
                tracker["count"] = 1
                tracker["syn_count"] = 0
                tracker["first_seen"] = current_time
                time_diff = 0.1 # Nolga bo'lish xatoligining oldini olish
            
            # --- 2. Protokollarni tekshirish va Shubhali holatlarni belgilash ---
            if pkt.haslayer(TCP): 
                protocol = "TCP"
                # To'g'ri SYN tekshiruvi
                if 'S' in str(pkt[TCP].flags):
                    tracker["syn_count"] += 1
                    # 1 soniyada 15 tadan ortiq SYN kelsa = SYN Flood yoki Port Scan
                    if tracker["syn_count"] > 15:
                        status = "Shubhali (SYN Flood/Scan)"
            elif pkt.haslayer(UDP): 
                protocol = "UDP"
                # UDP Flood
                if tracker["count"] > 50 and time_diff <= 1.0:
                    status = "Shubhali (UDP Flood)"
            elif pkt.haslayer(ICMP): 
                protocol = "ICMP"
                # Ping Flood / Smurf Attack
                if tracker["count"] > 20 and time_diff <= 1.0:
                    status = "Shubhali (Ping Flood)"

            if size > 1500:
                status = "Shubhali (Katta MTU)"

            # --- 3. GUI Qotib qolishini oldini olish (Anti-Freeze) ---
            is_suspicious = "Shubhali" in status
            
            # Shubhali paketlarni har doim, normal paketlarni esa har 0.1 soniyada bir marta UI'ga yuboramiz
            if is_suspicious or (current_time - self.last_ui_update > 0.1):
                packet_info = {
                    "src": ip_src,
                    "dst": ip_dst,
                    "proto": protocol,
                    "size": str(size),
                    "status": status
                }
                self.packet_detected.emit(packet_info)
                
                # Agar paket shubhali bo'lmasa, taymerni yangilaymiz
                if not is_suspicious:
                    self.last_ui_update = current_time


# 2. Asosiy Interfeys
class NetGuardApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CyberGuard Pro - Advanced Traffic Analyzer")
        self.resize(1100, 700)
        
        # Professional Dark Theme
        self.setStyleSheet("""
            QMainWindow { background-color: #0d1117; }
            QLabel { color: #c9d1d9; font-size: 14px; font-weight: bold; }
            QLineEdit {
                background-color: #161b22; color: #c9d1d9; border: 1px solid #30363d;
                padding: 10px; border-radius: 6px; font-size: 14px;
            }
            QPushButton { 
                color: white; border: none; padding: 10px 15px; 
                border-radius: 6px; font-weight: bold; font-size: 13px;
            }
            QPushButton#btnStart { background-color: #238636; }
            QPushButton#btnStart:hover { background-color: #2ea043; }
            QPushButton#btnStop { background-color: #da3633; }
            QPushButton#btnStop:hover { background-color: #f85149; }
            QPushButton#btnBlock { background-color: #d29922; }
            QPushButton#btnBlock:hover { background-color: #e3b341; }
            QPushButton#btnUnblock { background-color: #1f6feb; }
            QPushButton#btnUnblock:hover { background-color: #388bfd; }
            
            QTableWidget, QListWidget { 
                background-color: #161b22; color: #c9d1d9; 
                gridline-color: #30363d; border: 1px solid #30363d; border-radius: 6px;
            }
            QHeaderView::section { 
                background-color: #21262d; color: #c9d1d9; padding: 6px; 
                border: 1px solid #30363d; font-weight: bold;
            }
        """)

        self.blocked_ips = set() # Bloklangan IPlarni saqlash uchun to'plam
        self.start_time = 0
        self.packet_count = 0

        self.central_widget = QWidget()
        self.setCentralWidget(self.central_widget)
        self.main_layout = QVBoxLayout(self.central_widget)

        # ---------------- Yuqori panel ----------------
        self.top_panel = QHBoxLayout()
        self.header = QLabel("🛡️ Tarmoq Trafiki Monitoringi")
        self.status_label = QLabel("Holat: To'xtatilgan 🛑")
        self.status_label.setStyleSheet("color: #da3633;")
        self.stats_label = QLabel("Statistika: 0 paket")
        
        self.start_btn = QPushButton("▶ Boshlash")
        self.start_btn.setObjectName("btnStart")
        self.stop_btn = QPushButton("⏹ To'xtatish")
        self.stop_btn.setObjectName("btnStop")
        self.stop_btn.setEnabled(False)

        self.top_panel.addWidget(self.header)
        self.top_panel.addStretch()
        self.top_panel.addWidget(self.stats_label)
        self.top_panel.addSpacing(20)
        self.top_panel.addWidget(self.status_label)
        self.top_panel.addWidget(self.start_btn)
        self.top_panel.addWidget(self.stop_btn)
        self.main_layout.addLayout(self.top_panel)

        # ---------------- O'rta qism (Splitter) ----------------
        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        
        # Chap tomon: Asosiy jadval
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Manba IP", "Qabul qiluvchi IP", "Protokol", "Hajm", "Holat / Izoh"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.splitter.addWidget(self.table)

        # O'ng tomon: Bloklangan IPlar ro'yxati
        self.right_panel_widget = QWidget()
        self.right_panel = QVBoxLayout(self.right_panel_widget)
        self.right_panel.setContentsMargins(0, 0, 0, 0)
        self.blocked_label = QLabel("🚫 Bloklangan IPlar")
        self.blocked_list = QListWidget()
        self.right_panel.addWidget(self.blocked_label)
        self.right_panel.addWidget(self.blocked_list)
        self.splitter.addWidget(self.right_panel_widget)

        self.splitter.setSizes([800, 250]) # Dastlabki proportsiya
        self.main_layout.addWidget(self.splitter)

        # ---------------- Pastki panel (Boshqaruv) ----------------
        self.bottom_panel = QHBoxLayout()
        self.ip_input = QLineEdit()
        self.ip_input.setPlaceholderText("IP kiritish (masalan: 192.168.1.50) yoki jadvaldan tanlang")
        
        self.block_btn = QPushButton("🔒 IP Bloklash")
        self.block_btn.setObjectName("btnBlock")
        self.unblock_btn = QPushButton("🔓 Blokdan Ochish")
        self.unblock_btn.setObjectName("btnUnblock")

        self.bottom_panel.addWidget(self.ip_input)
        self.bottom_panel.addWidget(self.block_btn)
        self.bottom_panel.addWidget(self.unblock_btn)
        self.main_layout.addLayout(self.bottom_panel)

        # ---------------- Eventlarni ulash ----------------
        self.start_btn.clicked.connect(self.start_sniffing)
        self.stop_btn.clicked.connect(self.stop_sniffing)
        self.table.itemSelectionChanged.connect(self.autofill_ip)
        self.blocked_list.itemSelectionChanged.connect(self.autofill_from_list)
        self.block_btn.clicked.connect(self.block_custom_ip)
        self.unblock_btn.clicked.connect(self.unblock_custom_ip)

        # Oqim (Thread)
        self.sniffer = SnifferThread()
        self.sniffer.packet_detected.connect(self.update_table)

    def start_sniffing(self):
        self.table.setRowCount(0) # Yangi sessiya boshida tozalash
        self.packet_count = 0
        self.start_time = time.time()
        self.stats_label.setText("Statistika: Hisoblanmoqda...")
        
        self.sniffer.start()
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.status_label.setText("Holat: Ishlamoqda 🟢")
        self.status_label.setStyleSheet("color: #2ea043;")

    def stop_sniffing(self):
        self.sniffer.stop()
        elapsed_time = round(time.time() - self.start_time, 2)
        
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.status_label.setText("Holat: To'xtatildi 🛑")
        self.status_label.setStyleSheet("color: #da3633;")
        
        # Statistikani yangilash
        stats_text = f"Sessiya vaqti: {elapsed_time} s | Jami paketlar: {self.packet_count}"
        self.stats_label.setText(stats_text)
        
        # Pop-up orqali ham xabar beramiz
        QMessageBox.information(self, "Monitoring To'xtatildi", stats_text)

    def update_table(self, data):
        self.packet_count += 1
        
        if self.table.rowCount() > 500:
            self.table.removeRow(0)

        row = self.table.rowCount()
        self.table.insertRow(row)
        
        src_ip = data["src"]
        dst_ip = data["dst"]
        status = data["status"]
        
        # *** ASOSIY MANTIQ: Agar paket bloklangan IPga tegishli bo'lsa ***
        if src_ip in self.blocked_ips or dst_ip in self.blocked_ips:
            status = "⚠️ BLOKLANGAN IP TRAFIGI"
            
        self.table.setItem(row, 0, QTableWidgetItem(src_ip))
        self.table.setItem(row, 1, QTableWidgetItem(dst_ip))
        self.table.setItem(row, 2, QTableWidgetItem(data["proto"]))
        self.table.setItem(row, 3, QTableWidgetItem(data["size"]))
        
        status_item = QTableWidgetItem(status)
        
        # Ranglarni o'zgartirish
        if "BLOKLANGAN" in status:
            # Qizil va yorqin rang
            status_item.setForeground(Qt.GlobalColor.white)
            status_item.setBackground(Qt.GlobalColor.darkRed)
        elif "Shubhali" in status:
            status_item.setForeground(Qt.GlobalColor.yellow)
            
        self.table.setItem(row, 4, status_item)
        self.table.scrollToBottom()

    def autofill_ip(self):
        current_row = self.table.currentRow()
        if current_row != -1:
            ip = self.table.item(current_row, 0).text()
            self.ip_input.setText(ip)

    def autofill_from_list(self):
        current_item = self.blocked_list.currentItem()
        if current_item:
            self.ip_input.setText(current_item.text())

    def block_custom_ip(self):
        ip = self.ip_input.text().strip()
        if not ip: return
        
        if ip in self.blocked_ips:
            QMessageBox.warning(self, "Diqqat", f"{ip} allaqachon bloklangan!")
            return

        try:
            subprocess.run(["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"], check=True)
            self.blocked_ips.add(ip)
            self.blocked_list.addItem(ip)
            QMessageBox.information(self, "Bloklandi", f"{ip} muvaffaqiyatli bloklandi!")
        except subprocess.CalledProcessError:
            QMessageBox.critical(self, "Xatolik", "iptables komandasini bajarishda xatolik!")

    def unblock_custom_ip(self):
        ip = self.ip_input.text().strip()
        if not ip: return
        
        if ip not in self.blocked_ips:
            QMessageBox.warning(self, "Diqqat", f"{ip} bloklanganlar ro'yxatida yo'q!")
            return

        try:
            subprocess.run(["sudo", "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], check=True)
            self.blocked_ips.remove(ip)
            
            # Ro'yxatdan olib tashlash
            items = self.blocked_list.findItems(ip, Qt.MatchFlag.MatchExactly)
            if items:
                self.blocked_list.takeItem(self.blocked_list.row(items[0]))
                
            QMessageBox.information(self, "Ochildi", f"{ip} blokdan ochildi!")
            self.ip_input.clear()
        except subprocess.CalledProcessError:
            QMessageBox.critical(self, "Xatolik", "iptables komandasini bajarishda xatolik! IP aslida bloklanmagan bo'lishi mumkin.")

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("DIQQAT: Trafikni kuzatish va iptables ishlatish uchun 'sudo' talab qilinadi!")
        print("Dasturni ishga tushiring: sudo python3 fayl_nomi.py")
        sys.exit()

    app = QApplication(sys.argv)
    window = NetGuardApp()
    window.show()
    sys.exit(app.exec())
