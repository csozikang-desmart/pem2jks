"""蓝白科技感 QSS 样式。"""
QSS = """
#central {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
        stop:0 #0B1F3A, stop:0.55 #123E6B, stop:1 #0E2C50);
}
#title { color: #FFFFFF; font-size: 21px; font-weight: 600; letter-spacing: 2px; }
#subtitle { color: #7DD3FC; font-size: 12px; }
#card {
    background-color: rgba(255, 255, 255, 0.97);
    border-radius: 14px;
    border: 1px solid rgba(56, 189, 248, 0.35);
}
#cardLabel { color: #2563EB; font-size: 14px; font-weight: 600; }
QLabel { color: #1E293B; font-size: 13px; }
QLineEdit {
    background: #F1F5F9; border: 1px solid #CBD5E1; border-radius: 8px;
    padding: 7px 10px; font-size: 13px; color: #0F172A;
    selection-background-color: #38BDF8;
}
QLineEdit:focus { border: 1px solid #38BDF8; background: #FFFFFF; }
QPushButton {
    background: #2563EB; color: #FFFFFF; border: none; border-radius: 8px;
    padding: 8px 16px; font-size: 13px;
}
QPushButton:hover { background: #1D4ED8; }
QPushButton:disabled { background: #94A3B8; color: #E2E8F0; }
QPushButton#browse { background: #E0F2FE; color: #0369A1; padding: 7px 14px; }
QPushButton#browse:hover { background: #BAE6FD; }
QPushButton#generate {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #38BDF8, stop:1 #2563EB);
    color: #FFFFFF; font-size: 15px; font-weight: 600; min-height: 40px;
    letter-spacing: 4px;
}
QPushButton#generate:hover { background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
    stop:0 #0EA5E9, stop:1 #1D4ED8); }
QPushButton#openFolder { background: #10B981; }
QPushButton#openFolder:hover { background: #059669; }
QFrame#separator { background: rgba(37, 99, 235, 0.12); max-height: 1px; border: none; }
#envLabel { font-size: 12px; }
"""
