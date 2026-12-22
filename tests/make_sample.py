"""Synthetic workbook that mirrors the real sheet's structure and quirks (fake data)."""
import datetime as dt, random, sys
from openpyxl import Workbook
from openpyxl.worksheet.table import Table

random.seed(7)
wb = Workbook(); ws = wb.active; ws.title = "Active"
ws.append(["Hostname","Tag Number","Ownership","Owner (name or username)","Department","Location","Created Date","Last Modified Date","Notes","Ticket Number"])
depts = ["ICU","MedSurg","CBO","CBO ","PT accounts","PT Accounts","GSPN VOSC","Rehab","Cardiology","FP110","HIM"]
d0 = dt.date(2026,3,26)
for i in range(300):
    d = d0 + dt.timedelta(days=i*240//300)
    host = f"GSH{random.randint(60,99):03d}{random.randint(0,999999):06d}"
    ws.append([f" {host}" if i==5 else host, 61000+i, random.choice(["Individual","Shared","Shared "]),
               f"user{i}", random.choice(depts), f"Room {i}", d, d, random.choice(["","Win11 Refresh Project","Win10 Replacement","Kiosk"]),
               random.choice([None, 200000+i])])
ws.append(["GSH472000200", 61960, "Shared", "Jane Doe", "GSPN Diabetology", "MAB Suite", 46175, 46175, "Kiosk", 211001])
ws.append(["GSH092300117", 61592, "Individual", "A. User", "Information Services", "4CTE", dt.date(2026,4,21), dt.date(2026,4,21), None, None])
ws.append(["GSH092300117", 61927, "Individual", "A. User", "ISD EHR CT Manager", "4CTE", dt.date(2026,9,8), dt.date(2026,9,8), "Memory/Hardware Issue", 217231])
ws.append([None, 62013, "Individual", "Some Person", "ICU", "2043", dt.date(2026,7,17), dt.date(2026,7,17), "Win 11 Refresh Project", None])
ws.append(["GSH164500100", 44456, "Individual", "dg", "Psych Residency", "Buntin St.", None, None, "Still windows 10, just getting the location", 209849])
ws.append(["GSH094100107", 61175, "Individual", "A T", "Precert", "CBO", dt.date(2026,6,22), dt.date(2026,6,22), "Win11 Refresh Project", "GSH062100109"])
ws.append(["GSH483110221", 62565, "Shared", "shared", "IM110", "IM143", dt.date(2026,10,28), dt.date(2026,10,21), None, None])
ws.append(["gsh094100109", 62222, "Individual", "S C", "CBO", "Mgr Office", dt.date(2026,8,19), dt.date(2026,8,19), None, 215701])
ws.append(["GSH092000imp2", 61132, "Individual", "P M", "ISD", "Printer Room", dt.date(2026,5,7), dt.date(2026,5,7), None, None])
for _ in range(60): ws.append([None]*10)
ws.add_table(Table(displayName="WorkstationInventory", ref=f"A1:J{ws.max_row}"))
st = wb.create_sheet("Stock")
st.append(["Device","Available",None,"Total Monitor",None,None,"Total Desktop","Total Laptop"])
for n,q in [("Tiny",5),("Mini + GMKtech",27),("Misc Desktop",13),("ACE Magic",11),("Surface",5),("Laptop",9),("Monitor (HDMI)",20),("Monitor",6),
            ("Keyboard",19),("Mouse",4),("Desktop Speaker",3),("USB-A CD-ROM",3),("Headset",7),("USB-C to DP",67),("Avaya 9608",3)]:
    st.append([n,q])
st["D2"]="=SUM(B8,B9)"; st["G2"]="=$B$2+$B$3+$B$4"; st["H2"]="=$B$6+$B$7"
st.append(["Non-stock Items", None])
for n,q in [("Docking Station",4),("KVM Switch",4),("SpeechMike",9)]: st.append([n,q])
fb = wb.create_sheet("Frequent Buys")
fb.append(["Catgory","Item","Comment"])
fb.append(["Monitor","BenQ GW2490TC 24in","Standard-issue 24\""]); fb["B2"].hyperlink = "https://www.cdwg.com/product/benq-gw2490tc/9059307"
fb.append(["Desktop","https://www.amazon.com/dp/EXAMPLE","Anker USB A Hub"])
fb.append(["Voice","Oracle Item Number 20104694","9608G Phones"])
fb.append(["Bad","Evil link","x"]); fb["B5"].hyperlink = "javascript:alert(1)"
wb.save(sys.argv[1] if len(sys.argv)>1 else "sample.xlsx")
print("sample ok")


