import subprocess
import sys
import os

script = os.path.join(os.path.dirname(__file__), 'test_run.py')
python = r'c:\Users\Hans\Documents\Detector_enlaces\my_env\Scripts\python.exe'

print('Ejecutando test_run.py con timeout 30s...')
try:
    completed = subprocess.run(
        [python, script], capture_output=True, text=True, timeout=30)
    print('--- STDOUT ---')
    print(completed.stdout)
    print('--- STDERR ---')
    print(completed.stderr)
    print('Returncode:', completed.returncode)
except subprocess.TimeoutExpired:
    print('ERROR: Timeout expired (30s). El proceso pudo haber quedado bloqueado.')
except Exception as e:
    import traceback
    traceback.print_exc()
    print('ERROR al ejecutar test_run.py:', e)
