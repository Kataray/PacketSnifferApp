from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QAbstractItemView, QTreeWidget, QTreeWidgetItem

from analyzer.packet_details import packet_layers


class DetailPane(QTreeWidget):
    def __init__(self):
        super().__init__()
        self.setAccessibleName("Selected packet details")
        self.setHeaderHidden(True)
        self.setWordWrap(True)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)

    def show_record(self, record):
        self.clear()

        if record is None:
            return

        for layer_name, fields in packet_layers(record):
            layer_item = QTreeWidgetItem(self, [layer_name])

            for field_name, value in fields:
                text = f"{field_name}: {value}"
                field_item = QTreeWidgetItem(layer_item, [text])
                field_item.setToolTip(0, text)

        self.scrollToTop()