import os
import time
import logging

# Configure logging to write to a log file
logging.basicConfig(filename='suspiciousfilemonitor.log', level=logging.INFO, 
                    format='%(asctime)s - %(levelname)s - %(message)s')

# Function to check file permissions and modification time
def check_file_suspicious(file_path, suspicious_found):
    try:
        # Get file permissions
        permissions = oct(os.stat(file_path).st_mode)[-3:]
        
        # Check if the file was modified within the last minute
        mod_time = os.path.getmtime(file_path)
        if time.time() - mod_time < 60:
            logging.warning(f"File {file_path} was modified recently.")
            suspicious_found = True

        # Check for suspicious permissions (e.g., 777 is generally risky)
        if permissions == '777':
            logging.warning(f"File {file_path} has suspicious permissions: {permissions}")
            suspicious_found = True

    except Exception as e:
        logging.error(f"Error checking file {file_path}: {e}")
    
    return suspicious_found

# Function to monitor a directory for suspicious files within a given time limit
def monitor_directory(directory_path, time_limit=60):
    logging.info(f"Monitoring directory {directory_path} for suspicious files...")
    start_time = time.time()
    suspicious_found = False

    try:
        for root, dirs, files in os.walk(directory_path):
            for file in files:
                file_path = os.path.join(root, file)
                suspicious_found = check_file_suspicious(file_path, suspicious_found)
                
                # Check if we've exceeded the time limit
                if time.time() - start_time > time_limit:
                    logging.info("Time limit exceeded. Stopping monitoring.")
                    break
            else:
                continue
            break

    except Exception as e:
        logging.error(f"Error monitoring directory {directory_path}: {e}")

    if not suspicious_found:
        logging.info("No suspicious files detected.")
        print("No suspicious files detected.")

if __name__ == "__main__":
    # Specify the directory to monitor
    directory_to_monitor = '/path/to/your/directory'  # Change this path as needed
    
    # Monitor the directory with a time limit of 30 seconds
    monitor_directory(directory_to_monitor, time_limit=60)
