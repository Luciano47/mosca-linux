from mosca_linux import MoscaLinux
import tempfile, os
ok=0
def t(c):
    global ok; ok+=1 if c else 0
m=MoscaLinux()
for p in [23,21,3389,5555,4444]*4: t(m.vigiar_porta(p)=="ALERTA_PORTA_PERIGOSA")
for p in [443,80,22,8443,53]*4: t(m.vigiar_porta(p)=="OK")
for n in ["nc","hydra","john","hashcat","netcat"]*4: t(m.vigiar_processo(n)=="ALERTA_PROCESSO")
for n in ["python3","bash","firefox","code","systemd"]*2: t(m.vigiar_processo(n)=="OK")
for i in range(10): t(m.vigiar_login("root",5+i)=="ALERTA_FORCA_BRUTA_BLOQUEAR")
for i in range(10): t(m.vigiar_login("luciano",i%5)=="OK")
with tempfile.NamedTemporaryFile(delete=False,mode="w") as f: f.write("seguro"); caminho=f.name
h=m.hash_arquivo(caminho)
for i in range(5): t(m.vigiar_arquivo(caminho,h)=="OK")
for i in range(5): t(m.vigiar_arquivo(caminho,"falso")=="ALERTA_ARQUIVO_ALTERADO")
os.unlink(caminho)
print(f"{ok}/100"); assert ok==100
