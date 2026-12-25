# LoginWatch | Pehli baar ka setup

Windows 11, Python 3.13 x64, internet for pip. Is version ko alag folder mein rakho. Purane database ki zaroorat nahi hai.

1. ZIP par right-click > Extract All. Extracted LoginWatch folder ko D:\CyberSecurity-Projects\ mein rakho. Isi folder mein README.md aur Setup.cmd dikhne chahiye. VS Code > File > Open Folder se ye folder kholo.
2. Normal Windows session mein Setup.cmd double-click karo. Ye local .venv banayega, dependencies install karega aur tests chalayega. Last mein OK check karo. Agar Windows extension chhupata hai toh Explorer > View > Show > File name extensions enable karo.
3. Collector.cmd par right-click > Run as administrator (Windows 11 par Show more options mein mil sakta hai). Apne hi Windows account se UAC confirm karo. Sirf collector ko elevated permission do. Ek hi copy chalao.
4. Dashboard.cmd ko normal double-click karo. Dono windows khuli rakho. Browser mein http://127.0.0.1:5050 kholo. Receiving aane do. Har 10 seconds page refresh hoga.
5. Windows + L dabao aur correct PIN se unlock karo. 15-20 seconds baad Event history mein naye records dekho. Policy ke hisaab se IDs alag ho sakti hain. Deliberately wrong passwords try mat karo. Real alert ke bina zero alerts normal hain.
6. Export.cmd normal mode mein chalao. Win + R mein %LOCALAPPDATA%\LoginWatch likho. alerts.csv yahin milegi. No alerts hone par sirf header aayega. Repeat export purani CSV replace karta hai.
7. Stop karne ke liye dono terminal windows mein Ctrl+C dabao. Agar Terminate batch job? aaye toh Y. Agli baar steps 3 aur 4 hi chahiye.

## Manual commands
VS Code PowerShell mein normal mode se, project root par:

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe app.py
~~~

Separate Administrator PowerShell mein project folder open karo. Pehli command ek poll karke exit karti hai. Dusri continuous collection ke liye hai. Agar Collector.cmd pehle se chal raha hai toh doosra collector mat chalao.

~~~powershell
Set-Location D:\CyberSecurity-Projects\LoginWatch
.\.venv\Scripts\python.exe collector.py --once
.\.venv\Scripts\python.exe collector.py
~~~

## Troubleshooting
- Access denied: Apne authorized admin terminal mein sirf collector run karo. Audit policy automatically change nahi hoti.
- Waiting for collector: Dono processes ka Windows profile same hona chahiye. Agar UAC par kisi doosre admin ka username dena padta hai toh dono ko alag data folders milenge. Is setup mein same authorized account use karo.
- Paused: Last database heartbeat 15 seconds se purana hai. Collector console check karo. Dashboard restart karne se collector start nahi hota.
- Port in use: Doosra Dashboard.cmd band karo. Sirf 127.0.0.1 use karo.
- Screenshot share karne se pehle username, hostname, IP aur personal path hide karo. Private SQLite ya CSV upload mat karo.

## GitHub par publish
Pehle local tests aur dashboard check karo. GitHub par empty private repository LoginWatch banao. Auto README, license aur gitignore skip karo. VS Code terminal mein:

~~~powershell
git init
git add .gitignore .github README.md START-HERE.md requirements.txt core.py collector.py app.py static templates docs tests Setup.cmd Collector.cmd Dashboard.cmd Export.cmd
git diff --cached --stat
git status --short
~~~

Sirf source, docs aur workflows staged hone chahiye. Git author name aur verified ya GitHub noreply email check karo. Neeche YOUR_USERNAME ko apne GitHub username se replace karo.

~~~powershell
git commit -m "Build Windows logon monitoring and local alert dashboard"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/LoginWatch.git
git push -u origin main
~~~

GitHub ke Actions tab mein Windows tests check karo. Public tabhi karo jab private details, screenshots aur reports ka final review kar liya ho. GitHub web upload mein hidden folders miss ho sakte hain. Git commands inhe include karti hain.
