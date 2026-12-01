# TODO: kulsum - start/stop buttons

from PyQt6.QtCore import QTimer
from PyQt6.QtWidgets import *

from analyzer.live_capture import PACKET_QUEUE, start_live_capture, stop_live_capture, get_dropped_packet_count

# method: begin live capture when button clicked on window
def start_capture_clicked(window, start_button, stop_button):

    # if table is filled from last capture, ask user if they want to export first (table will be cleared)
    if window.packet_table.rowCount() > 0:
        reply = QMessageBox.question(window, "Export packets?", "Do you want to export the captured packets before starting a new capture? (The table will be cleared)", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply == QMessageBox.StandardButton.Yes:
            # do not restart capture, close dialog box and let user export first
            return

        # clear the table
        window.packet_table.clear_table()
            
    try:
        start_live_capture()
    except Exception as e:
        QMessageBox.critical(window, "Error", f"Failed to start live capture: {str(e)}")
        return

    # move packets from the queue into the table using a timer
    window.capture_timer = QTimer(window)
    window.capture_timer.timeout.connect(lambda: add_queued_packets(window))
    window.capture_timer.start(200)

    start_button.setEnabled(False)
    stop_button.setEnabled(True)

    # disable export and import buttons
    window.export_button.setEnabled(False)
    window.open_button.setEnabled(False)


# method: add packets from queue into table as they are captured
def add_queued_packets(window):
    while not PACKET_QUEUE.empty():
        # skip a packet that can't be added instead of crashing the app
        try:
            window.packet_table.add_raw_packet(PACKET_QUEUE.get())
        except Exception as e:
            QMessageBox.critical(window, "Error", f"Skipped a packet: {str(e)}")


# method: stop live capture when button clicked on window
def stop_capture_clicked(window, start_button, stop_button):
    # stop moving packets into the table (if capture was running)
    if hasattr(window, "capture_timer"):
        window.capture_timer.stop()

    try:
        stop_live_capture()
        if(get_dropped_packet_count() > 0):
            QMessageBox.information(window, "Dropped packets", f"Number of dropped packets: {get_dropped_packet_count()}")
    except Exception as e:
        QMessageBox.critical(window, "Error", f"Failed to stop live capture: {str(e)}")
        return

    start_button.setEnabled(True)
    stop_button.setEnabled(False)

    window.export_button.setEnabled(True)
    window.open_button.setEnabled(True)
