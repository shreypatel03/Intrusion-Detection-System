import subprocess
import logging
import time

# Configure logging to write to a log file
logging.basicConfig(filename='ids_master.log', level=logging.INFO, 
                    format='%(asctime)s - %(levelname)s - %(message)s')

def run_script_with_timeout(script_name, timeout=60):
    """Function to run a script with a timeout and log its status."""
    try:
        logging.info(f"Running {script_name} with a timeout of {timeout} seconds...")
        
        # Run the script and enforce the timeout
        process = subprocess.Popen(['python', script_name])
        
        # Wait for the script to finish, or timeout after the specified duration
        process.wait(timeout=timeout)
        
        # Log the completion of the script
        logging.info(f"Finished running {script_name} within the {timeout} second limit.")
        
    except subprocess.TimeoutExpired:
        # If the script exceeds the timeout, terminate the process
        logging.warning(f"{script_name} exceeded the {timeout} second limit. Terminating process.")
        process.terminate()
    except subprocess.CalledProcessError as e:
        # Log any errors that occur during the script execution
        logging.error(f"Error running {script_name}: {e}")
    except Exception as e:
        # Catch any other unexpected errors
        logging.error(f"Unexpected error while running {script_name}: {e}")

if __name__ == "__main__":
    # List of scripts to run in order (replacing bruteforce.py with suspiciousfilemonitor.py)
    scripts = [
        'capturepacket.py',         # Capture network packets first
        'activenetwork.py',         # Monitor active network connections
        'portscan.py',              # Detect port scan activity
        'suspiciousfilemonitor.py', # Check for suspicious file activities (new script)
        'logindetect.py',           # Monitor login attempts
        'DetectDDOS.py'             # Detect DDoS attacks
    ]
    
    # Run each script with a timeout and log its status
    for script in scripts:
        run_script_with_timeout(script, timeout=60)  # Run the script with a 60-second timeout
        
        # Delay of 5 seconds before running the next script
        logging.info(f"Waiting 5 seconds before running the next script...")
        time.sleep(5)  # Sleep for 5 seconds

    logging.info("All IDS scripts have been run successfully.")