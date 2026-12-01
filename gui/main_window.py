# Katarina Mantay -- 11/20/2026

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import *
from analyzer.packet_table import PacketTable
from gui.filter_bar import FilterBar
from gui.file_dialogs import open_capture, export_capture

from analyzer.live_capture import start_live_capture
from analyzer.live_capture import stop_live_capture

from gui.capture_controls import start_capture_clicked, stop_capture_clicked

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("PacketSnifferApp")
        self.resize(1200, 800)

        # creates the table, the UI view, uses the data, selects entire row, stretches table.
        self.packet_table = PacketTable()
        self.packet_table_view = QTableView()
        self.packet_table_view.setModel(self.packet_table)
        self.packet_table_view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.packet_table_view.horizontalHeader().setStretchLastSection(True)

        # i created some temp stand ins but @yas @lara @kulsum @kavish replace when doing please
        self.capture_controls = self.make_capture_controls()  
        self.file_buttons = self.make_file_buttons()           
        self.filter_bar = self.make_filter_bar()               
        self.detail_pane = self.make_detail_pane()             

        # capture controls and file buttons
        top_row = QHBoxLayout()
        top_row.addWidget(self.capture_controls)
        top_row.addWidget(self.file_buttons)
        top_row.addStretch()

        # layout (controls/files -> filter -> packet table -> detail box)
        main_layout = QVBoxLayout()
        main_layout.addLayout(top_row)
        main_layout.addWidget(self.filter_bar)
        main_layout.addWidget(self.packet_table_view, 3)
        main_layout.addWidget(self.detail_pane, 1)

        # put layout in window
        central_widget = QWidget()
        central_widget.setLayout(main_layout)
        self.setCentralWidget(central_widget)

        # show detail pane on click
        self.packet_table_view.selectionModel().currentRowChanged.connect(self.on_row_selected)

        # status bar (how many packets)
        self.packet_table.rowsInserted.connect(self.update_status_bar)
        self.packet_table.modelReset.connect(self.update_status_bar)
        self.update_status_bar()

    # NOTE : the parts down here need to be REPLACED/WORKED ON by whoever is assigned that part, these are placeholders cuz I wanted to test the UI

    # kulsum: Wi-Fi label start and stop buttons
    def make_capture_controls(self):
        layout = QHBoxLayout()
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(QLabel("Interface:"))
        layout.addWidget(QLabel("Wi-Fi"))

        # start: call live capture method from live_capture.py
        self.start_button = QPushButton("Start capture")
        self.start_button.clicked.connect(lambda: start_capture_clicked(self, self.start_button, self.stop_button))
        layout.addWidget(self.start_button)

        # stop: call method to stop live capture from live_capture.py
        self.stop_button = QPushButton("Stop")
        self.stop_button.clicked.connect(lambda: stop_capture_clicked(self, self.start_button, self.stop_button))
        layout.addWidget(self.stop_button)

        widget = QWidget()
        widget.setLayout(layout)
        return widget


    # yas: open and export buttons
    def make_file_buttons(self):
        layout = QHBoxLayout()
        layout.setContentsMargins(0, 0, 0, 0)

        self.open_button = QPushButton("Open file...")
        self.open_button.clicked.connect(lambda: open_capture(self))
        layout.addWidget(self.open_button)

        self.export_button = QPushButton("Export...")
        self.export_button.clicked.connect(lambda: export_capture(self))
        layout.addWidget(self.export_button)

        widget = QWidget()
        widget.setLayout(layout)
        return widget

    # kavish: protocol dropdown and four text boxes, clear button
    def make_filter_bar(self):
        filter_bar = FilterBar()
        # whenever the filter changes, give it to the table so it can hide/show packets
        filter_bar.filter_changed.connect(self.packet_table.apply_filter)
        return filter_bar

    # makes a text box
    def make_text_box(self, minimum_width):
        text_box = QLineEdit()
        text_box.setMinimumWidth(minimum_width)
        return text_box

    # lara: the box that shows what's inside the selected packet
    def make_detail_pane(self):
        from gui.detail_pane import DetailPane
        pane = DetailPane()
        selection = self.packet_table_view.selectionModel()
        selection.selectionChanged.connect(self.on_row_selected)
        self.packet_table.modelReset.connect(pane.clear)
        return pane
          

    # this needs to be replaced @lara when you do the detail pane
    def on_row_selected(self, current_index, previous_index):
        selection = self.packet_table_view.selectionModel()
        current = selection.currentIndex()

        if not selection.isSelected(current):
            rows = selection.selectedRows()
            if not rows:
                self.detail_pane.clear()
                return
            current = rows[0]

        record = self.packet_table.get_record_at_row(current.row())
        self.detail_pane.show_record(record)
        return   

    # how many packets are visible out of total
    def update_status_bar(self):
        visible_count = len(self.packet_table.get_visible_packet_records())
        total_count = len(self.packet_table.get_all_packet_records())
        self.statusBar().showMessage(f"{visible_count} of {total_count} packets")
        
    
