from pathlib import Path

from PyQt6.QtWidgets import QFileDialog, QInputDialog, QMessageBox

from analyzer.packet_record import packet_to_record
from analyzer.pcap_files import (
    CaptureFileError, export_csv, export_pcap, export_pcapng, read_capture,
)

exporters = {"PCAP": export_pcap, "PCAPNG": export_pcapng, "CSV": export_csv}
extensions = {"PCAP": ".pcap", "PCAPNG": ".pcapng", "CSV": ".csv"}


def open_capture(window):
    """Read the capture successfully before replacing current packets."""
    path, _ = QFileDialog.getOpenFileName(
        window, "Open capture file", "",
        "Capture files (*.pcap *.pcapng);;PCAP files (*.pcap);;"
        "PCAPNG files (*.pcapng);;All files (*)",
    )
    if not path:
        return
    if window.packet_table.get_all_packet_records():
        warning = QMessageBox.warning(
            window, "Clear table?",
            "Importing a capture will clear any current packets. Continue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if warning != QMessageBox.StandardButton.Yes:
            return
    try:
        packets = read_capture(path)
        for packet in packets:
            packet_to_record(packet)
    except Exception as error:
        QMessageBox.critical(window, "Open failed", str(error))
        return

    window.packet_table.clear_table()
    for packet in packets:
        window.packet_table.add_raw_packet(packet)
    window.update_status_bar()
    if not packets:
        QMessageBox.information(window, "Empty capture", "This capture contains no packets.")


def export_capture(window):
    """Ask for scope, format and filename, then export the chosen records."""
    scope, accepted = QInputDialog.getItem(
        window, "Export packets", "Which packets?",
        ["All packets", "Visible packets (current filter)"], 0, False,
    )
    if not accepted:
        return
    table = window.packet_table
    # Flush any pending debounced filter before taking the visible selection.
    if scope != "All packets" and hasattr(window, "filter_bar"):
        if window.filter_bar.typing_timer.isActive():
            window.filter_bar.send_filter()
    records = list(table.get_all_packet_records() if scope == "All packets"
                   else table.get_visible_packet_records())
    if not records:
        QMessageBox.information(window, "Nothing to export", "There are no packets in this selection.")
        return
    file_format, accepted = QInputDialog.getItem(
        window, "Export format", "File format:", list(extensions), 0, False,
    )
    if not accepted:
        return
    extension = extensions[file_format]
    path, _ = QFileDialog.getSaveFileName(
        window, "Export packets", "packets" + extension,
        f"{file_format} files (*{extension})",
        options=QFileDialog.Option.DontConfirmOverwrite,
    )
    if not path:
        return
    suffix = Path(path).suffix.lower()
    if suffix != extension:
        if suffix in extensions.values():
            path = str(Path(path).with_suffix(extension))
        else:
            path += extension
    if Path(path).exists():
        answer = QMessageBox.question(
            window, "Replace file?", f"Replace {Path(path).name}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
    try:
        exporters[file_format](path, records)
    except CaptureFileError as error:
        QMessageBox.critical(window, "Export failed", str(error))
        return
    QMessageBox.information(
        window, "Export complete", f"Exported {len(records)} packets to:\n{path}",
    )
