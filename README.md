# Bug-Bounty-Automate (Beginner)
Automated web reconnaissance and 10-section security triage report generator in Python, powered by a Colab-hosted 14B model (for authorized targets only).


Step 1 — Open Google Colab: Go to Google Colab and sign in with your Google account.

Step 2 — Create a New Notebook & Select GPU: Click New Notebook, then open Runtime > Change runtime type and select T4 GPU (recommended for running the 14B model smoothly).

Step 3 — Run the Colab Setup Code: Paste the Colab setup code into a code cell (not a terminal), run it (Shift + Enter), and wait until the model loads and generates a public tunnel link (e.g., [https://xxxx.trycloudflare.com](https://xxxx.trycloudflare.com)).

Step 4 — Configure & Run the Python Scanner: Copy the generated link, paste it into COLAB_URL inside your local Python scanner script (bug_bounty_pro_scanner.py / bug.py), make sure requests is installed (pip install requests), and run the script from your terminal/command prompt.

Step 5 — Enter Target & Review the Report: Enter an authorized target URL when prompted, wait for the scan and AI analysis to complete, and open the generated .md report file saved in your project folder (manually verifying all findings before any triage or submission).
