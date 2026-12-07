# -*- coding: utf-8 -*-
"""Каркасные макеты (wireframe) для КП: серо-белые экраны по структуре curseach.

Кегль подписей увеличен (FS=1.6), чтобы макеты читались в печати на 15-16 см.

    python docs/kp/mockups.py [каталог]
"""
import os, math
from PIL import Image, ImageDraw, ImageFont
def _fp():
    try:
        import matplotlib
        p=os.path.join(os.path.dirname(matplotlib.__file__),"mpl-data","fonts","ttf")
        if os.path.exists(p+"/DejaVuSans.ttf"):
            return p+"/DejaVuSans.ttf",p+"/DejaVuSans-Bold.ttf",p+"/DejaVuSansMono.ttf",p+"/DejaVuSansMono-Bold.ttf"
    except Exception: pass
    b=os.path.join(os.path.dirname(os.path.abspath(__file__)),"mockup_fonts")
    return b+"/JBM-Regular.ttf",b+"/JBM-Bold.ttf",b+"/JBM-Regular.ttf",b+"/JBM-Bold.ttf"
FR,FB,FM,FMB=_fp()
INK="#2E2E2E";SUB="#5A5A5A";MUT="#8F8F8F";LINE="#C6C6C6";LINED="#9E9E9E"
PANEL="#FAFAFA";BLOCK="#E6E6E6";BLOCK2="#D6D6D6";WHITE="#FFFFFF";HEAD="#EFEFEF"
OUT=os.path.dirname(os.path.abspath(__file__))
FS=1.6  # масштаб кегля: подписи макетов читаются в печати


class WF:
    def __init__(s,w=1600,h=1000,bg=WHITE):
        s.W,s.H=w,h;s.im=Image.new("RGB",(w,h),bg);s.d=ImageDraw.Draw(s.im);s._fc={}
    def f(s,sz,b=False,m=False):
        sz=max(8,int(round(sz*FS)))
        k=(sz,b,m)
        if k not in s._fc:s._fc[k]=ImageFont.truetype((FMB if b else FM) if m else (FB if b else FR),sz)
        return s._fc[k]
    def t(s,x,y,txt,sz=22,c=INK,b=False,m=False,a="la"):s.d.text((x,y),txt,font=s.f(sz,b,m),fill=c,anchor=a)
    def wrap(s,txt,sz,maxw,b=False,m=False):
        lines=[];cur=""
        for w in txt.split():
            p=(cur+" "+w).strip()
            if cur and s.tw(p,sz,b,m)>maxw:lines.append(cur);cur=w
            else:cur=p
        if cur:lines.append(cur)
        return lines
    def tw(s,txt,sz=22,b=False,m=False):return s.f(sz,b,m).getbbox(txt)[2]
    def box(s,x,y,w,h,fill=None,outline=LINE,width=2,r=8,dash=False):
        if dash:
            s.d.rounded_rectangle((x,y,x+w,y+h),radius=r,fill=fill)
            for xx in range(int(x)+r,int(x+w)-r,20):
                s.d.line((xx,y,xx+10,y),fill=outline,width=width);s.d.line((xx,y+h,xx+10,y+h),fill=outline,width=width)
            for yy in range(int(y)+r,int(y+h)-r,20):
                s.d.line((x,yy,x,yy+10),fill=outline,width=width);s.d.line((x+w,yy,x+w,yy+10),fill=outline,width=width)
        else:s.d.rounded_rectangle((x,y,x+w,y+h),radius=r,fill=fill,outline=outline,width=width)
    def bar(s,x,y,w,h=12,fill=BLOCK):s.d.rounded_rectangle((x,y,x+w,y+h),radius=4,fill=fill)
    def label(s,x,y,txt):
        s.t(x,y,">",24,MUT,b=True);s.t(x+s.tw(">",24,True)+12,y,txt,24,INK,b=True)
    def inp(s,x,y,w,h,txt,m=True,ph=False,sz=18):
        s.box(x,y,w,h,fill=WHITE,outline=LINED,width=2,r=6);s.t(x+14,y+h//2,txt,sz,MUT if ph else SUB,m=m,a="lm")
    def btn(s,x,y,txt,h=46,primary=False,sz=18,pad=22,disabled=False):
        w=s.tw(txt,sz,True)+pad*2
        s.box(x,y,w,h,fill=BLOCK2 if primary else WHITE,outline=LINED if primary else LINE,width=2,r=6)
        s.t(x+w//2,y+h//2,txt,sz,MUT if disabled else (INK if primary else SUB),b=True,a="mm");return w
    def chk(s,x,y,ck=False,sz=20):
        s.box(x,y,sz,sz,fill=WHITE,outline=LINED,width=2,r=3)
        if ck:s.d.line((x+4,y+sz//2,x+sz//2-1,y+sz-5),fill=SUB,width=3);s.d.line((x+sz//2-1,y+sz-5,x+sz-4,y+4),fill=SUB,width=3)
    def header(s):
        s.t(150,40,"DEVSECOPS // СКАНЕР REST API",30,INK,b=True)
        bt="ПОЛЬЗОВАТЕЛЬ: admin";bw=s.tw(bt,16,True)+36
        s.box(1450-bw,42,bw,40,fill=PANEL,outline=LINE,width=2,r=6);s.t(1450-bw+18,62,bt,16,SUB,b=True,a="lm")
        x=1450
        for txt in ["ВЫЙТИ","СПРАВОЧНИК УЯЗВИМОСТЕЙ","О ПРОЕКТЕ"]:
            w=s.tw(txt,15,True)+32;x-=w
            s.box(x,96,w,36,fill=WHITE,outline=LINED if txt=="ВЫЙТИ" else LINE,width=2,r=6)
            s.t(x+w//2,114,txt,15,INK if txt=="ВЫЙТИ" else SUB,b=True,a="mm");x-=12
        s.d.line((150,150,1450,150),fill=LINED,width=3)
    def tabs(s,active):
        x=150;y=170
        for txt in ["[ СКАНЕР ]","[ ИСТОРИЯ ]"]:
            w=s.tw(txt,20,True)+40
            act=(txt=="[ СКАНЕР ]" and active=="СКАНЕР") or (txt=="[ ИСТОРИЯ ]" and active=="ИСТОРИЯ")
            s.box(x,y,w,48,fill=BLOCK2 if act else WHITE,outline=LINED if act else LINE,width=3 if act else 2,r=4)
            s.t(x+w//2,y+24,txt,20,INK if act else MUT,b=True,a="mm");x+=w+12
        s.d.line((150,222,1450,222),fill=LINE,width=2)
    def save(s,name):s.im.save(os.path.join(os.path.dirname(os.path.abspath(__file__)),name));print("  ",name,s.im.size)

def login():
    d=WF();px,py,pw,ph=540,180,520,620
    d.box(px,py,pw,ph,fill=PANEL,outline=LINED,width=3,r=4)
    d.t(800,225,"DEVSECOPS // ВХОД",26,INK,b=True,a="mt");d.t(800,268,"СКАНЕР REST API",15,MUT,a="mt")
    d.t(580,320,"ЛОГИН",13,SUB,b=True);d.inp(580,344,440,50,"admin",sz=16)
    d.t(580,424,"ПАРОЛЬ",13,SUB,b=True);d.inp(580,448,440,50,"••••••••",sz=16)
    d.box(580,538,440,54,fill=WHITE,outline=LINED,width=3,r=4);d.t(800,565,"ВОЙТИ",20,INK,b=True,a="mm")
    for xx in range(580,1020,20):d.d.line((xx,632,xx+10,632),fill=LINE,width=2)
    d.t(800,660,"GUEST / GUEST — только просмотр",14,MUT,a="mt")
    d.save("mockup_login.png")

def scanner():
    d=WF(1600,1330);d.header();d.tabs("СКАНЕР")
    X,AW,IX,IW=150,1300,170,1260
    d.box(X,252,AW,112,fill=PANEL,outline=LINE,width=2,r=8);d.label(IX,268,"ЦЕЛЕВОЙ URL")
    b1=d.tw("ЗАПУСТИТЬ",17,True)+52;b2=d.tw("ОСТАНОВИТЬ",17,True)+52;iw=IW-b1-b2-24
    d.inp(IX,306,iw,52,"http://127.0.0.1:8000");d.btn(IX+iw+12,306,"ЗАПУСТИТЬ",h=52,primary=True,sz=17,pad=26);d.btn(IX+iw+12+b1+12,306,"ОСТАНОВИТЬ",h=52,sz=17,pad=26)
    d.box(X,384,AW,112,fill=PANEL,outline=LINE,width=2,r=8);d.label(IX,400,"РЕЖИМ СКАНИРОВАНИЯ")
    mw=(IW-24)//3
    for i,(txt,act) in enumerate([("БЫСТРЫЙ",False),("ПОЛНЫЙ",True),("СВОЙ",False)]):
        mx=IX+i*(mw+12);d.box(mx,432,mw,48,fill=BLOCK2 if act else WHITE,outline=LINED if act else LINE,width=3 if act else 2,r=6)
        d.t(mx+mw//2,456,txt,18,INK if act else MUT,b=True,a="mm")
    d.box(X,516,AW,300,fill=PANEL,outline=LINE,width=2,r=8);d.label(IX,532,"АВТОРИЗАЦИЯ")
    fw=(IW-32-12)//2
    d.box(IX,562,IW,92,fill=WHITE,outline=LINE,width=2,r=6);d.t(IX+16,572,"АККАУНТ 1 — ОСНОВНОЙ («АЛИСА»)",14,SUB,b=True)
    for xx in range(IX+16,IX+IW-16,16):d.d.line((xx,596,xx+8,596),fill=LINE,width=1)
    for k,(lab,v) in enumerate([("ЛОГИН","alice"),("ПАРОЛЬ","alice123")]):
        fx=IX+16+k*(fw+12);d.t(fx,604,lab,11,MUT,b=True);d.inp(fx,620,fw,30,v,sz=14,ph=True)
    d.box(IX,666,IW,132,fill=WHITE,outline=LINED,width=2,r=6,dash=True);d.t(IX+16,676,"АККАУНТ 2 — ЧУЖОЙ АККАУНТ («БОБ»)",14,SUB,b=True)
    d.t(IX+16,700,"Нужен для cross-user IDOR: может ли Боб открыть данные Алисы. Необязателен.",13,SUB)
    for k,(lab,v) in enumerate([("ЛОГИН","bob"),("ПАРОЛЬ","bob123")]):
        fx=IX+16+k*(fw+12);d.t(fx,726,lab,11,MUT,b=True);d.inp(fx,742,fw,30,v,sz=14,ph=True)
    d.box(X,836,AW,470,fill=PANEL,outline=LINE,width=2,r=8)
    stats=[("КРИТИЧНО","0",26),("ВЫСОКО","0",26),("СРЕДНЕ","0",26),("НИЗКО","0",26),("ОЦЕНКА","100",26),("СТАТУС","ОЖИДАНИЕ",15)]
    sw=(IW-5*12)//6
    for i,(lab,val,vs) in enumerate(stats):
        sx=IX+i*(sw+12);d.box(sx,854,sw,96,fill=WHITE,outline=LINE,width=2,r=6)
        d.t(sx+sw//2,878,lab,12,SUB,b=True,a="mm");d.t(sx+sw//2,914,val,vs,INK,b=True,m=True,a="mm")
    d.box(IX,966,IW,14,fill=HEAD,outline=LINE,width=2,r=4);d.t(IX+IW,988,"ЗАПРОСОВ 0 / —",11,MUT,a="ra")
    d.box(IX,1014,IW,220,fill=WHITE,outline=LINE,width=2,r=6);d.t(IX+16,1034,"> ожидание команды...",16,MUT,m=True)
    for k,w in enumerate([760,620,840,540]):d.bar(IX+16,1070+k*24,w)
    btns=["СФОРМИРОВАТЬ ОТЧЁТ (HTML / PDF)","ЭКСПОРТ JSON","ЭКСПОРТ CSV","ЭКСПОРТ EXCEL"]
    ws=[d.tw(t,15,True)+36 for t in btns];x=IX+IW-(sum(ws)+3*12)
    for t,w in zip(btns,ws):
        d.box(x,1250,w,44,fill=WHITE,outline=LINE,width=2,r=6);d.t(x+w//2,1272,t,15,MUT,b=True,a="mm");x+=w+12
    d.save("mockup_scanner.png")

def history():
    d=WF(1600,1120);d.header();d.tabs("ИСТОРИЯ")
    X,AW,IX,IW=150,1300,170,1260
    d.box(X,252,AW,330,fill=PANEL,outline=LINE,width=2,r=8);d.label(IX,268,"ДИНАМИКА УЯЗВИМОСТЕЙ")
    ax,ay,aw,ah=IX+40,300,IW-80,260
    d.d.line((ax,ay,ax,ay+ah),fill=LINED,width=2);d.d.line((ax,ay+ah,ax+aw,ay+ah),fill=LINED,width=2)
    for i in range(1,4):d.d.line((ax,ay+ah*i//4,ax+aw,ay+ah*i//4),fill=LINE,width=1)
    for col,off,dash in [("#4A4A4A",0,[]),("#7A7A7A",14,[12,6]),("#A8A8A8",30,[4,6]),("#C8C8C8",46,[2,8])]:
        pts=[(ax+10+i*(aw-20)//12,ay+ah-18-off-int(38*math.sin(i/2.1+off))-(i%3)*7) for i in range(13)]
        for i in range(len(pts)-1):
            x1,y1=pts[i];x2,y2=pts[i+1]
            if dash:
                seg=math.hypot(x2-x1,y2-y1);n=max(1,int(seg//(dash[0]+dash[1])))
                for k in range(n+1):
                    t1=min(1,(k*(dash[0]+dash[1]))/seg);t2=min(1,(k*(dash[0]+dash[1])+dash[0])/seg)
                    d.d.line((x1+(x2-x1)*t1,y1+(y2-y1)*t1,x1+(x2-x1)*t2,y1+(y2-y1)*t2),fill=col,width=3)
            else:d.d.line((pts[i],pts[i+1]),fill=col,width=3)
    lx=IX+IW-330
    for lab,col in [("CRIT","#4A4A4A"),("HIGH","#7A7A7A"),("MED","#A8A8A8"),("LOW","#C8C8C8")]:
        d.d.line((lx,318,lx+34,318),fill=col,width=4);d.t(lx+42,318,lab,16,SUB,b=True,a="lm");lx+=74
    d.box(X,602,AW,430,fill=PANEL,outline=LINE,width=2,r=8);d.label(IX,618,"ИСТОРИЯ СКАНИРОВАНИЙ")
    d.t(IX,668,"> ЦЕЛЬ",16,SUB,b=True,a="lm");d.inp(IX+110,648,IW-110,40,"фильтр по адресу цели…",ph=True,sz=15)
    cols=[("",44),("ID",60),("ДАТА (МСК)",270),("ЦЕЛЬ",340),("CRIT",60),("HIGH",60),("MED",60),("LOW",60),("ДЕЙСТВИЯ",260)]
    ty=704;d.box(IX,ty,IW,38+3*72,fill=WHITE,outline=LINE,width=2,r=6);d.d.rectangle((IX,ty,IX+IW,ty+38),fill=HEAD)
    cx=IX+10
    for lab,cw in cols:
        if lab:d.t(cx,ty+19,lab,12 if lab in ("CRIT","HIGH","MED","LOW") else 15,SUB,b=True,a="lm")
        cx+=cw
    rows=[(True,"14","02.12.2026 12:04","http://127.0.0.1:8000","2","5","8","4"),
          (False,"13","02.12.2026 10:15","http://127.0.0.1:8000","0","1","3","2"),
          (False,"12","01.12.2026 18:30","http://api.test.local","1","4","5","3")]
    ry=ty+38
    for row in rows:
        cx=IX+10;d.chk(cx+4,ry+26,row[0]);cx+=cols[0][1]
        for i in range(1,8):
            d.t(cx,ry+36,row[i],16,SUB,m=(i in(1,2,4,5,6,7)),a="lm");cx+=cols[i][1]
        bx,by=cx,ry+8
        for k,txt in enumerate(["ОТЧЁТ","ДИАГРАММА","ZIP","УДАЛИТЬ"]):
            bw=max(96,d.tw(txt,13,True)+22)
            d.box(bx,by,bw,30,fill=WHITE,outline=LINED if txt=="УДАЛИТЬ" else LINE,width=2,r=4)
            d.t(bx+bw//2,by+15,txt,13,SUB,b=True,a="mm")
            if k%2==0:bx+=bw+8
            else:bx=cx;by+=32
            if k==0:bx=cx+max(96,d.tw("ОТЧЁТ",13,True)+22)+8
        ry+=72;d.d.line((IX+8,ry,IX+IW-8,ry),fill=LINE,width=1)
    d.t(800,986,"‹ НАЗАД    стр. 1 / 3 · показано 1–10 из 24    ВПЕРЁД ›",13,SUB,a="mm")
    d.btn(X,1052,"ОЧИСТИТЬ ВСЮ ИСТОРИЮ",h=44,sz=14)
    rx=1450
    for txt,pr in [("СРАВНИТЬ (0/2)",False),("ОБНОВИТЬ",True),("ЭКСПОРТ ИСТОРИИ (XLSX)",False)]:
        w=d.tw(txt,14,True)+36;rx-=w;d.btn(rx,1052,txt,h=44,sz=14,primary=pr);rx-=12
    d.save("mockup_history.png")

def vulns():
    d=WF();d.header()
    d.t(150,168,"СПРАВОЧНИК УЯЗВИМОСТЕЙ",26,INK,b=True);d.t(1450,176,"← К СКАНЕРУ",15,MUT,a="ra")
    d.box(150,224,1300,50,fill=WHITE,outline=LINED,width=2,r=8)
    d.d.ellipse((170,238,194,262),outline=MUT,width=3);d.d.line((192,260,204,272),fill=MUT,width=3)
    d.t(218,249,"Поиск по названию, CWE или описанию...",18,MUT,a="lm")
    cards=[("SQL Injection","SQL-инъекция","CRITICAL","CWE-89 · OWASP A03:2021"),
           ("Broken Object Level Authorization","IDOR / BOLA","CRITICAL","CWE-639 · OWASP API1:2023"),
           ("Cross-Site Scripting (XSS)","Межсайтовый скриптинг","MEDIUM","CWE-79 · OWASP A07:2021"),
           ("Security Misconfiguration","Небезопасная конфигурация","MEDIUM","CWE-16 · OWASP A05:2021"),
           ("Sensitive Data Exposure","Утечка данных","HIGH","CWE-200 · OWASP A02:2021"),
           ("Rate Limiting","Ограничение запросов","LOW","CWE-770 · OWASP API4:2023")]
    cw,chh=630,170
    for i,(en,ru,lv,tags) in enumerate(cards):
        cx=150+(i%2)*(cw+40);cy=304+(i//2)*(chh+24)
        d.box(cx,cy,cw,chh,fill=PANEL,outline=LINE,width=2,r=10)
        bw=d.tw(lv,14,True)+24;d.box(cx+cw-bw-18,cy+16,bw,30,fill=BLOCK,outline=LINED,width=1,r=4)
        d.t(cx+cw-bw//2-18,cy+31,lv,14,INK,b=True,a="mm")
        for li,ln in enumerate(d.wrap(en,18,cw-bw-56,b=True)):d.t(cx+20,cy+16+li*26,ln,18,INK,b=True)
        d.t(cx+20,cy+74,ru,16,SUB)
        d.bar(cx+20,cy+104,420);d.bar(cx+20,cy+122,340);d.t(cx+20,cy+142,tags,14,MUT,m=True)
    d.save("mockup_vulns.png")

def report():
    d=WF(1600,1240,bg="#EDEDED")
    rx=1450
    for txt,pr in [("Закрыть",False),("С диаграммой",False),("Скачать PDF",True),("Скачать всё (ZIP)",True)]:
        w=d.tw(txt,14,True)+32;rx-=w;d.box(rx,28,w,36,fill=BLOCK2 if pr else WHITE,outline=LINED if pr else LINE,width=2,r=4)
        d.t(rx+w//2,46,txt,14,INK if pr else SUB,b=True,a="mm");rx-=10
    px,py,pw,ph=300,88,1000,1120
    d.d.rectangle((px+6,py+6,px+pw+6,py+ph+6),fill="#DDDDDD");d.d.rectangle((px,py,px+pw,py+ph),fill=WHITE,outline=LINE,width=2)
    mx,mw=350,900
    rw=max(d.tw("Документ № 20261202-01",14,True),d.tw("Дата (МСК): 02.12.2026 12:04",12))
    tsz=20
    while tsz>12 and d.tw("Отчёт об аудите безопасности API",tsz,True)>1250-rw-30-mx:tsz-=1
    d.t(mx,124,"Отчёт об аудите безопасности API",tsz,INK,b=True);d.t(mx,162,"DEVSECOPS SECURITY ASSESSMENT",12,MUT,b=True)
    d.t(1250,128,"Документ № 20261202-01",14,INK,b=True,a="ra");d.t(1250,158,"Дата (МСК): 02.12.2026 12:04",12,SUB,a="ra")
    d.d.line((mx,186,1250,186),fill=INK,width=2)
    my=210;d.box(mx,my,mw,176,fill=WHITE,outline=LINE,width=2,r=0)
    meta=[("Целевой ресурс","http://127.0.0.1:8000"),("Режим сканирования","Полный (34 проверки)"),
          ("Дата и время (МСК)","02.12.2026 12:04"),("Покрытие","24 эндпоинта, 27 поверхностей, 714/3000 запросов")]
    kw=max(d.tw(k,13,True) for k,_ in meta)+26
    for i,(k,v) in enumerate(meta):
        cy=my+i*44;d.d.rectangle((mx,cy,mx+kw,cy+44),fill=HEAD,outline=LINE,width=1)
        d.d.rectangle((mx+kw,cy,mx+mw,cy+44),outline=LINE,width=1)
        d.t(mx+12,cy+22,k,13,SUB,b=True,a="lm");d.t(mx+kw+12,cy+22,v,13,INK,m=(i in(0,2)),a="lm")
    d.t(mx,406,"СВОДКА РЕЗУЛЬТАТОВ",15,INK,b=True);d.d.line((mx,432,1250,432),fill=LINE,width=1)
    summ=[("Оценка безопасности","0"),("Критично","2"),("Высоко","5"),("Средне","8"),("Низко","4")]
    sw=(mw-4*14)//5;sx=mx
    for lab,val in summ:
        d.box(sx,450,sw,92,fill=WHITE,outline=LINE,width=2,r=0);d.d.line((sx,450,sx+sw,450),fill=LINED,width=3)
        d.t(sx+sw//2,484,val,26,INK,b=True,m=True,a="mm");d.t(sx+sw//2,516,lab.replace("Оценка безопасности","Оценка\nбезопасности"),11,MUT,b=True,a="mm");sx+=sw+14
    d.t(mx,576,"НАЙДЕННЫЕ УЯЗВИМОСТИ",15,INK,b=True);d.d.line((mx,602,1250,602),fill=LINE,width=1)
    cols=[("Уровень",115),("Тип",155),("Эндпоинт",205),("Описание",210),("Рекомендация",215)]
    ty=620;d.d.rectangle((mx,ty,mx+mw,ty+36),fill=INK);cx=mx
    for lab,cw in cols:d.t(cx+10,ty+18,lab,12,WHITE,b=True,a="lm");cx+=cw
    rows=[("CRITICAL","IDOR (BOLA)","/api/orders/{id}","Доступ к чужим заказам","Проверять владельца объекта"),
          ("CRITICAL","SQL Injection","/api/users/{id}","Инъекция в параметр id","Параметризованные запросы"),
          ("HIGH","Data Exposure","/api/config","Секреты в ответе API","Редактировать секреты"),
          ("MEDIUM","Missing X-Frame","/*","Нет защиты от clickjacking","X-Frame-Options: DENY")]
    ry=ty+36
    for row in rows:
        cx=mx
        for i,val in enumerate(row):
            d.d.rectangle((cx,ry,cx+cols[i][1],ry+64),outline=LINE,width=1)
            if i==0:
                bw=d.tw(val,11,True)+16;d.box(cx+8,ry+18,bw,26,fill=BLOCK,outline=LINED,width=1,r=2);d.t(cx+8+bw//2,ry+31,val,11,INK,b=True,a="mm")
            else:
                fsz=11 if i==4 else 12
                lns=d.wrap(val,fsz,cols[i][1]-16,m=(i==2))
                y0=ry+32-(len(lns)-1)*12
                for li,ln in enumerate(lns):d.t(cx+10,y0+li*24,ln,fsz,INK if i==1 else SUB,m=(i==2),a="lm")
            cx+=cols[i][1]
        ry+=64
    d.d.line((mx,948,1250,948),fill=LINE,width=1)
    d.t(mx,962,"Отчёт сформирован автоматически системой DevSecOps Scanner",11,MUT);d.t(1250,962,"02.12.2026 12:04",11,MUT,a="ra")
    d.save("mockup_report.png")

if __name__=="__main__":
    import sys
    if len(sys.argv)>1: OUT=sys.argv[1]
    os.makedirs(OUT,exist_ok=True)
    print("Каркасные макеты (серо-белые):");login();scanner();history();vulns();report()
