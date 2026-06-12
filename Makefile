.PHONY: setup test seed demo report

setup:
	pip install -r requirements.txt

test:
	pytest tests/ -v

seed:
	python seed_data.py

demo:
	python triage.py --alert "53 failed logins from 185.220.101.45 on host web-prod-01 in 4 minutes" --output output/scenario1_brute_force.html
	python triage.py --alert "cmd.exe spawned by w3wp.exe on host web-prod-01" --output output/scenario2_process.html
	python triage.py --alert "847MB outbound transfer to 45.33.32.156 from host db-server-02 at 02:14" --output output/scenario3_exfil.html

report:
	xdg-open output/scenario1_brute_force.html 2>/dev/null || open output/scenario1_brute_force.html 2>/dev/null || echo "Open output/scenario1_brute_force.html in your browser"
