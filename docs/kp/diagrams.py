"""Диаграммы пояснительной записки КП (use-case, ER, архитектура, алгоритм).

Каждая диаграмма рисуется СРАЗУ в физическом размере, в котором она вставляется
в .docx (FIG_SIZE_CM), поэтому кегль на рисунке равен кеглю в документе (8-10 пт
вместо прежних 4-6 пт при ужатии большой картинки до 16 см).

    python docs/kp/diagrams.py [каталог]
"""
from __future__ import annotations
import sys
from pathlib import Path
CM=1/2.54
FIG_SIZE_CM={"use_case":(16.5,10.95),"er":(16.0,10.94),"architecture":(16.5,9.57),"scan_flow":(11.5,17.32)}
INK="#1A1A1A"; LINE="#333333"; WIRE="#9A9A9A"; BLUE="#EAF1FB"; HEAD="#DCE6F5"
def _plt():
    import matplotlib; matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams["font.family"]="DejaVu Sans"; plt.rcParams["axes.unicode_minus"]=False
    return plt
class Canvas:
    """Холст в дюймах: 1 единица данных = 1 дюйм = 72 пт."""
    def __init__(self,w,h):
        self.plt=_plt(); self.w,self.h=w,h
        self.fig=self.plt.figure(figsize=(w,h),dpi=300); self.ax=self.fig.add_axes([0,0,1,1])
        self.ax.set_xlim(0,w); self.ax.set_ylim(0,h); self.ax.axis("off")
        self.fig.canvas.draw(); self.rnd=self.fig.canvas.get_renderer()
    def text_w(self,s,fs,bold=False,mono=False):
        t=self.ax.text(0,0,s,fontsize=fs,fontweight="bold" if bold else "normal",family="monospace" if mono else "DejaVu Sans")
        bb=t.get_window_extent(renderer=self.rnd); t.remove(); return bb.width/self.fig.dpi
    def wrap(self,s,fs,max_w,bold=False,mono=False):
        lines=[];cur=""
        for word in s.split():
            p=(cur+" "+word).strip()
            if cur and self.text_w(p,fs,bold,mono)>max_w: lines.append(cur); cur=word
            else: cur=p
        if cur: lines.append(cur)
        return lines
    def text(self,x,y,s,fs=9,bold=False,mono=False,color=INK,ha="center",va="center",z=5,rot=0):
        return self.ax.text(x,y,s,fontsize=fs,ha=ha,va=va,color=color,fontweight="bold" if bold else "normal",family="monospace" if mono else "DejaVu Sans",rotation=rot,zorder=z,linespacing=1.25)
    def box(self,x,y,w,h,fc="#FFFFFF",ec=LINE,lw=0.9,z=3,rounded=True):
        from matplotlib.patches import FancyBboxPatch, Rectangle
        p=(FancyBboxPatch((x+0.02,y+0.02),w-0.04,h-0.04,boxstyle="round,pad=0.02,rounding_size=0.05",fc=fc,ec=ec,lw=lw,zorder=z) if rounded else Rectangle((x,y),w,h,fc=fc,ec=ec,lw=lw,zorder=z))
        self.ax.add_patch(p)
    def label_box(self,x,y,w,h,lines,fs=9,bold_first=False,fc=BLUE,mono=False,pad=0.10,lead=0.155):
        self.box(x,y,w,h,fc=fc); n=len(lines); top=y+h/2+(n-1)*lead/2
        for i,ln in enumerate(lines): self.text(x+w/2,top-i*lead,ln,fs=fs,bold=(bold_first and i==0),mono=mono)
    def line(self,p1,p2,color=WIRE,lw=0.7,z=1,dashed=False):
        self.ax.plot([p1[0],p2[0]],[p1[1],p2[1]],color=color,lw=lw,zorder=z,linestyle="--" if dashed else "-",solid_capstyle="round")
    def arrow(self,p1,p2,label="",fs=7.5,dashed=False,color=LINE,lx=0.0,ly=0.09,rot=0):
        self.ax.annotate("",xy=p2,xytext=p1,zorder=4,arrowprops={"arrowstyle":"-|>","lw":0.9,"color":color,"shrinkA":0,"shrinkB":0,"linestyle":"--" if dashed else "-"})
        if label: self.text((p1[0]+p2[0])/2+lx,(p1[1]+p2[1])/2+ly,label,fs=fs,color="#444444",rot=rot,z=6)
    def save(self,path):
        self.fig.savefig(path,dpi=300,facecolor="white"); self.plt.close(self.fig); return Path(path)
def _canvas(name):
    w,h=FIG_SIZE_CM[name]; return Canvas(w*CM,h*CM)
def draw_use_case(path):
    c=_canvas("use_case"); ax=c.ax
    from matplotlib.patches import Ellipse
    c.box(1.10,0.12,4.52,3.90,fc="none",lw=1.0,z=2,rounded=False); c.text(3.36,3.86,"DevSecOps-сканер",fs=10,bold=True)
    left=["Аутентификация","Запуск сканирования","Выбор режима и проверок","Наблюдение журнала (WS)","Остановка скана","Отчёты и экспорт","История и сравнение","Фильтр истории по датам"]
    right=[("Справочник уязвимостей",3.146),("О проекте",2.672),("Запрос OpenAPI и зонды",1.724),("Запрос сведений OSV",0.776)]
    ly=[3.62-i*0.474 for i in range(8)]; ew,eh=2.10,0.30; lx,rx=2.22,4.50
    def actor(x,y,name):
        ax.add_patch(c.plt.Circle((x,y+0.20),0.055,fill=False,ec=LINE,lw=0.9,zorder=5))
        c.line((x,y+0.145),(x,y-0.01),color=LINE,lw=0.9,z=5); c.line((x-0.10,y+0.09),(x+0.10,y+0.09),color=LINE,lw=0.9,z=5)
        c.line((x,y-0.01),(x-0.09,y-0.15),color=LINE,lw=0.9,z=5); c.line((x,y-0.01),(x+0.09,y-0.15),color=LINE,lw=0.9,z=5)
        c.text(x,y-0.26,name,fs=8.5,bold=True)
    for y in ly: c.line((0.70,2.15),(lx-ew/2+0.05,y))
    for _,y in right[:2]:
        c.line((0.70,2.15),(rx-ew/2+0.05,y)); c.line((5.90,3.30),(rx+ew/2-0.05,y))
    c.line((5.90,2.05),(rx+ew/2-0.05,right[2][1])); c.line((5.90,0.80),(rx+ew/2-0.05,right[3][1]))
    for y,name in zip(ly,left):
        ax.add_patch(Ellipse((lx,y),ew,eh,fc=BLUE,ec=LINE,lw=0.8,zorder=3)); c.text(lx,y,name,fs=8.5)
    for name,y in right:
        ax.add_patch(Ellipse((rx,y),ew,eh,fc=BLUE,ec=LINE,lw=0.8,zorder=3)); c.text(rx,y,name,fs=8.5)
    actor(0.55,2.15,"Администратор"); actor(6.05,3.30,"Гость"); actor(6.05,2.05,"Целевое API"); actor(6.05,0.80,"OSV.dev")
    c.arrow((lx+ew/2,ly[1]),(rx-ew/2,right[2][1]),dashed=True)
    c.ax.text(3.60,2.20,"«include»",fontsize=7.5,ha="center",va="center",color="#444444",rotation=270,zorder=6,bbox={"fc":"white","ec":"none","pad":1.2})
    return c.save(path)
def draw_er(path):
    c=_canvas("er"); pitch,head,pad=0.165,0.28,0.05
    def entity(x,top,w,title,fields):
        h=head+pitch*len(fields)+pad; y=top-h
        c.box(x,y,w,h,fc="#FFFFFF",z=3,rounded=False); c.box(x,top-head,w,head,fc=HEAD,z=4,rounded=False)
        fs=9
        while fs>7.5 and c.text_w(title,fs,bold=True)>w-0.14: fs-=0.5
        c.text(x+w/2,top-head/2,title,fs=fs,bold=True,z=6)
        for i,f in enumerate(fields): c.text(x+0.10,top-head-pitch*(i+0.5),f,fs=8,mono=True,ha="left",z=6)
        return x,y,w,h,top
    scans=entity(0.12,4.21,2.55,"scans — история сканирований",["PK id BIGINT IDENTITY","   target_url TEXT","   scan_date TEXT (UTC ISO)","   critical / high INTEGER","   medium / low INTEGER","   results_json TEXT (JSON)","   mode TEXT","   partial INTEGER","   partial_reason TEXT","   endpoints_count INTEGER","   surfaces_count INTEGER","   requests_used INTEGER","   requests_max INTEGER","   webhook_url TEXT","FK project_id INTEGER"])
    projects=entity(3.35,4.21,2.60,"projects — проекты",["PK id BIGINT IDENTITY","   name TEXT UNIQUE"])
    profiles=entity(3.35,3.39,2.60,"auth_profiles — учётные записи цели",["PK id BIGINT IDENTITY","   name TEXT UNIQUE","   auth_type TEXT","   username / password TEXT","   api_key_header / value TEXT","   form_fields TEXT (JSON)","   login_path TEXT"])
    schedules=entity(3.35,1.745,2.60,"schedules — расписания сканов",["PK id BIGINT IDENTITY","   target_url TEXT","   mode TEXT",'   "interval" INTEGER (мин)',"FK profile_id INTEGER","   webhook_url TEXT","   enabled INTEGER","   last_run DOUBLE PRECISION"])
    def ry(e,i): return e[4]-head-pitch*(i+0.5)
    def rx(e): return e[0]+e[2]
    y_fk=ry(scans,14); y_pk=ry(projects,0); x1=rx(scans); x2=projects[0]
    c.arrow((x1,y_fk),(x2,y_pk))
    tw=c.text_w("N : 1",8); yl=y_pk-0.30
    xl=x1+(x2-x1)*(yl-y_fk)/(y_pk-y_fk)
    c.ax.text(xl-0.10-tw/2,yl,"N : 1",fontsize=8,ha="center",va="center",color="#444444",zorder=6,bbox={"fc":"white","ec":"none","pad":1.0})
    y_fk2=ry(schedules,4); y_pk2=ry(profiles,0); xs=6.06
    c.line((rx(schedules),y_fk2),(xs,y_fk2),color=LINE,lw=0.9,z=4)
    c.line((xs,y_fk2),(xs,y_pk2),color=LINE,lw=0.9,z=4)
    c.arrow((xs,y_pk2),(rx(profiles),y_pk2))
    c.ax.text(xs+0.15,(y_fk2+y_pk2)/2,"N : 1",fontsize=8,ha="center",va="center",color="#444444",rotation=90,zorder=6,bbox={"fc":"white","ec":"none","pad":1.0})
    note=("projects, auth_profiles и schedules используются только через REST API (планирование): "
          "в веб-интерфейсе (вкладки «Сканер» и «История») их нет. Связи логические (без FOREIGN KEY): "
          "целостность контролируется кодом.")
    for i,ln in enumerate(c.wrap(note,8,2.55)): c.text(0.12,1.22-i*0.155,ln,fs=8,color="#444444",ha="left")
    return c.save(path)
def draw_architecture(path):
    c=_canvas("architecture")
    c.label_box(0.10,2.50,1.35,0.85,["Браузер","Jinja2 + JS"],fs=9,bold_first=True,fc="#E8F5E9",lead=0.20)
    c.box(2.00,1.30,2.50,2.25,fc=BLUE)
    title="DEVSECOPS // СКАНЕР REST API"; fs=9.5
    while fs>8 and c.text_w(title,fs,bold=True)>2.34: fs-=0.5
    c.text(3.25,3.32,title,fs=fs,bold=True)
    for i,ln in enumerate(["FastAPI, порт 8001","маршруты: вход, сканирование,","история, планирование, профили и др.","движок ScanTask + 34 проверки","отчёты: SARIF / PDF / XLSX / ZIP"]): c.text(3.25,2.90-i*0.30,ln,fs=8)
    c.label_box(5.05,2.50,1.35,0.85,["Учебная цель","FastAPI :8000"],fs=9,bold_first=True,fc="#FFF3E0",lead=0.20)
    c.label_box(0.10,0.15,1.50,0.80,["Chromium","(Playwright, PDF)"],fs=8.5,bold_first=True,fc="#FCE4EC",lead=0.19)
    c.label_box(2.30,0.15,1.90,0.80,["PostgreSQL 16","история сканирований"],fs=9,bold_first=True,fc="#F3E5F5",lead=0.20)
    c.label_box(5.05,0.15,1.35,0.80,["OSV.dev","(внешний сервис)"],fs=8.5,bold_first=True,fc="#FFFDE7",lead=0.19)
    c.arrow((1.45,2.92),(2.00,2.92),"HTTP / WS",fs=7.5,ly=0.13)
    c.arrow((4.50,2.92),(5.05,2.92)); c.text(4.775,3.13,"HTTP-\nзонды",fs=7.5,color="#444444")
    c.arrow((3.25,1.30),(3.25,0.95),"SQL",fs=7.5,lx=0.22,ly=0.0)
    c.arrow((4.30,1.30),(5.60,0.95),"HTTPS",fs=7.5,lx=0.05,ly=0.13)
    c.arrow((2.20,1.30),(1.00,0.95),"рендер PDF",fs=7.5,lx=-0.05,ly=0.13)
    return c.save(path)
def draw_scan_flow(path):
    c=_canvas("scan_flow")
    steps=["Приём POST /scan: валидация URL, anti-SSRF","Создание ScanTask, запуск в отдельном потоке","Загрузка OpenAPI-спецификации целевого API","Построение поверхностей атаки (path / query / body)","Параллельный прогон проверок (asyncio.gather, семафор 8)","Перед каждым запросом: бюджет / RPS / отмена","Агрегация и дедупликация находок","Расчёт оценки: 100 − (20·C + 10·H + 5·M + 2·L)","Сохранение в PostgreSQL, отправка webhook","Отчёты: HTML / PDF / CSV / XLSX / JSON / SARIF / ZIP"]
    x,w,h,gap=0.14,4.25,0.52,0.16; top=c.h-0.08; centers=[]
    for i,s in enumerate(steps):
        y=top-h-i*(h+gap); c.label_box(x,y,w,h,c.wrap(s,9,w-0.22),fs=9,lead=0.17); centers.append((x+w/2,y,y+h))
    for i in range(len(centers)-1): c.arrow((centers[i][0],centers[i][1]),(centers[i+1][0],centers[i+1][2]))
    return c.save(path)
ALL={"use_case":draw_use_case,"er":draw_er,"architecture":draw_architecture,"scan_flow":draw_scan_flow}
if __name__=="__main__":
    out=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parent/"img"
    out.mkdir(parents=True,exist_ok=True)
    for name,fn in ALL.items(): print(" ",fn(out/f"{name}.png"))
