import pyshark
from datetime import datetime
import csv

# Open the file capture object
cap = pyshark.FileCapture("sample.pcap")

# Prepare CSV file
csv_filename = "timestamp_comparison.csv"
csv_file = open(csv_filename, 'w', newline='', encoding='utf-8')
csv_writer = csv.writer(csv_file)

# Write CSV header
csv_writer.writerow([
    'Packet Number',
    'PCAPNG Timestamp',
    'Capture Time',
    'PCAPNG Epoch',
    'Capture Epoch',
    'Difference (seconds)',
    'Difference (milliseconds)',
    'Difference (microseconds)',
    'Comparison'
])

# Iterate through the packets
for pkt in cap:
    print(f"Processing Packet Number: {pkt.number}")
    
    try:
        # Get pcapng_timestamp from file-pcapng_local layer
        pcapng_layer = pkt['file-pcapng_local']
        pcapng_timestamp_str = pcapng_layer.pcapng_timestamp
        
        # Get capture time from frame layer
        if hasattr(pkt, 'frame_info'):
            capture_time_epoch = pkt.frame_info.time_epoch
            capture_time_str = pkt.frame_info.time if hasattr(pkt.frame_info, 'time') else None
        elif hasattr(pkt, 'frame'):
            capture_time_epoch = pkt.frame.time_epoch
            capture_time_str = pkt.frame.time if hasattr(pkt.frame, 'time') else None
        else:
            capture_time_epoch = None
            capture_time_str = None
        
        # Parse the pcapng timestamp
        # Format: "Dec 11, 2025 00:10:23.716983392 Central Standard Time"
        timestamp_parts = pcapng_timestamp_str.rsplit(' ', 3)
        datetime_part = ' '.join(timestamp_parts[:3])
        
        # Parse the datetime (keep only first 6 digits of microseconds)
        dt_str, microsec_part = datetime_part.rsplit('.', 1)
        microsec = microsec_part[:6]
        datetime_with_micro = f"{dt_str}.{microsec}"
        
        pcapng_dt = datetime.strptime(datetime_with_micro, "%b %d, %Y %H:%M:%S.%f")
        pcapng_epoch = pcapng_dt.timestamp()
        
        # Calculate the difference if both timestamps are available
        if capture_time_epoch:
            capture_ts = float(capture_time_epoch)
            difference = pcapng_epoch - capture_ts
            diff_ms = difference * 1000
            diff_us = difference * 1000000
            
            if difference > 0:
                comparison = "PCAPNG LATER"
            elif difference < 0:
                comparison = "PCAPNG EARLIER"
            else:
                comparison = "IDENTICAL"
            
            # Write to CSV
            csv_writer.writerow([
                pkt.number,
                pcapng_timestamp_str,
                capture_time_str if capture_time_str else capture_time_epoch,
                f"{pcapng_epoch:.9f}",
                f"{capture_ts:.9f}",
                f"{difference:.9f}",
                f"{diff_ms:.6f}",
                f"{diff_us:.3f}",
                comparison
            ])
            
            # Print summary to console
            print(f"  Difference: {diff_ms:.6f} ms ({comparison})")
        else:
            csv_writer.writerow([
                pkt.number,
                pcapng_timestamp_str,
                'N/A',
                f"{pcapng_epoch:.9f}",
                'N/A',
                'N/A',
                'N/A',
                'N/A',
                'NO CAPTURE TIME'
            ])
            print(f"  No capture time available")
            
    except KeyError:
        csv_writer.writerow([pkt.number, 'N/A', 'N/A', 'N/A', 'N/A', 'N/A', 'N/A', 'N/A', 'LAYER NOT FOUND'])
        print(f"  file-pcapng_local layer not found")
    except Exception as e:
        csv_writer.writerow([pkt.number, 'ERROR', 'ERROR', 'ERROR', 'ERROR', 'ERROR', 'ERROR', 'ERROR', str(e)])
        print(f"  Error: {e}")

# Close files
csv_file.close()
cap.close()

print(f"\n--- Processing Complete ---")
print(f"Results exported to: {csv_filename}")