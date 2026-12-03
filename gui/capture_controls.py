# TODO: kulsum - start/stop buttons

from PyQt6.QtCore import QTimer
from PyQt6.QtWidgets import *

from analyzer.live_capture import PACKET_QUEUE, start_live_capture, stop_live_capture, get_dropped_packet_count

# method: begin live capture when button clicked on window
def start_capture_clicked(window, start_button, stop_button):

    # guard against multiple start button clicks
    if getattr(window, "_capture_running", False):
        return
    window._capture_running = True

    # disable start button and enable stop button
    start_button.setEnabled(False)
    stop_button.setEnabled(True)

    # disable export and import buttons
    window.export_button.setEnabled(False)
    window.open_button.setEnabled(False)

    # if table is filled from last capture, confirm before clearing it for the new capture
    if len(window.packet_table.get_all_packet_records()) > 0:
        reply = QMessageBox.question(window, "Start new capture?", "Start a new capture? This will clear the current packets from the table. Export them first if you want to keep them.", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        
        if reply == QMessageBox.StandardButton.No:
            # do not restart capture, close dialog box so user can export first
            return

        # clear the table
        window.packet_table.clear_table()
            
    try:
        start_live_capture()
    except Exception as e:
        QMessageBox.critical(window, "Error", f"Failed to start live capture: {str(e)}")
        return

    # use timer to check queue periodically and transfer packets to table
    # reuse same timer if one already exists, otherwise create a new one
    if not hasattr(window, "capture_timer"):
        window.capture_timer = QTimer(window)
        window.capture_timer.timeout.connect(lambda: add_queued_packets(window))
    window.capture_timer.start(200)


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

    window._capture_running = False

    try:
        stop_live_capture()
        if(get_dropped_packet_count() > 0):
            QMessageBox.information(window, "Dropped packets", f"Number of dropped packets: {get_dropped_packet_count()}")
    except Exception as e:
        # ask user if they want to quit because capture isnt stopping
        reply = QMessageBox.question(window, "Error", f"Failed to stop live capture: {str(e)}. Do you want to quit?", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply == QMessageBox.StandardButton.Yes:
            window.close()
    finally:
        # turn buttons back on
        start_button.setEnabled(True)
        stop_button.setEnabled(False)
        window.export_button.setEnabled(True)
        window.open_button.setEnabled(True)
