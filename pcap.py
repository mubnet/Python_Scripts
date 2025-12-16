import pyshark

# 1. Open the file capture object
cap = pyshark.FileCapture("sample.pcap")

# 2. Iterate through the packets and break after the first one
for pkt in cap:  # cap is iterable, so use it in a loop
    print(f"--- First Packet Found (Packet Number: {pkt.number}) ---")

    # 3. Process the first packet's layers and fields
    for layer in pkt.layers:
        print(f"\n: {layer.layer_name}")
        
        # Accessing fields directly often works better than iterating over field_names
        # But we'll stick to your original logic with the try/except for robustness
        for field_name in layer.field_names:
            try:
                # Use getattr() as an alternative safe way to access field values
                value = layer.get_field_value(field_name) 
                print(f"  {layer.layer_name}.{field_name}")
            except Exception:
                # Silently ignore fields that cannot be accessed easily
                pass
    
    # 4. VERY IMPORTANT: Close the iterator/capture object
    cap.close()
    
    # We found the first one, so we exit the loop
    break 

print("\n--- Processing Complete ---")