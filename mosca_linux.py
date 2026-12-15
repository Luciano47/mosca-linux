"""Mosca Linux - vigia silenciosa para Linux (Ubuntu, Debian, Fedora, Arch...).
Observa arquivos, portas, processos e logins. Anomalia = alerta codificado + bloqueio sugerido.
Educacional/defensivo, roda no seu Linux, nao ataca ninguem."""
import hashlib, os, platform, socket
from mosca_seguranca import MoscaSeguranca
PORTAS_PERIGOSAS={23,21,3389,5555,4444,1337}
PROCESSOS_SUSPEITOS={"nc","netcat","ncat","mimikatz","hydra","john","hashcat"}
class MoscaLinux:
    def __init__(self):
        self.mosca=MoscaSeguranca(); self.sistema=platform.system(); self.alertas=[]
    def hash_arquivo(self,caminho):
        h=hashlib.sha256()
        with open(caminho,"rb") as f:
            for b in iter(lambda:f.read(8192),b""): h.update(b)
        return h.hexdigest()
    def vigiar_arquivo(self,caminho,hash_esperado):
        atual=self.hash_arquivo(caminho)
        if atual!=hash_esperado:
            self.alertas.append(("arquivo_alterado",caminho)); self.mosca.vigiar("linux",f"arquivo alterado {caminho}")
            return "ALERTA_ARQUIVO_ALTERADO"
        return "OK"
    def vigiar_porta(self,porta):
        if porta in PORTAS_PERIGOSAS:
            self.alertas.append(("porta_perigosa",porta)); return "ALERTA_PORTA_PERIGOSA"
        return "OK"
    def vigiar_processo(self,nome):
        if nome.lower() in PROCESSOS_SUSPEITOS:
            self.alertas.append(("processo_suspeito",nome)); return "ALERTA_PROCESSO"
        return "OK"
    def vigiar_login(self,usuario,tentativas):
        if tentativas>=5:
            self.alertas.append(("forca_bruta",usuario)); return "ALERTA_FORCA_BRUTA_BLOQUEAR"
        return "OK"
    def relatorio(self):
        return {"sistema":self.sistema,"alertas":len(self.alertas),"mosca_ativa":True}
if __name__=="__main__":
    m=MoscaLinux(); print(m.relatorio()); print(m.vigiar_porta(23)); print(m.vigiar_login("root",9)); print("Mosca Linux ativa")
