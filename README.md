# Automation Monitoring

Flask-server met SQLite, gebruikersbeheer, een Linux-agent en een Windows-agent. De server luistert binnen de container op TCP 5000. Compose publiceert deze als TCP 8080 op managementserver `192.168.50.59`.

## Beveiliging

- Dashboardroutes vereisen een gebruikerssessie.
- Wachtwoorden worden opgeslagen met Werkzeug password hashing; plaintext wachtwoorden worden niet opgeslagen.
- De eerste beheerder wordt bij de eerste start gemaakt met `ADMIN_USERNAME` en `ADMIN_PASSWORD` uit `.env`.
- Formulieren hebben CSRF-controle.
- De sessiecookie is HttpOnly, Secure en SameSite Strict.
- De agent verstuurt via HTTPS. De agent controleert het zelfondertekende servercertificaat.
- Elke agentrequest bevat de token `supercooletoken`, een UTC-tijdstempel, een unieke nonce en een HMAC-SHA256-handtekening over tijdstempel, nonce en exacte requestbody.
- De server accepteert maximaal vijf minuten tijdsverschil en weigert een nonce die al gebruikt is. Daardoor kan een onderschept request niet eenvoudig opnieuw worden afgespeeld.

De HMAC is een digitale berichtauthenticatiecode met een gedeeld geheim, geen asymmetrische digitale handtekening met publieke/private sleutels. HTTPS verzorgt transportencryptie en serverauthenticatie.

## 1. Server op Rocky Linux / Proxmox

Plaats de projectmap op de managementserver. Installeer Podman, podman-compose en OpenSSL indien nodig. Ga naar de projectmap:

```bash
cd automation_monitoring
cp .env.example .env
openssl rand -hex 32
nano .env
```

Pas in `.env` `FLASK_SECRET_KEY` aan naar een willekeurige lange sleutel en `ADMIN_PASSWORD` naar een sterk wachtwoord van minimaal 12 tekens. De API-token blijft exact `supercooletoken`, zoals afgesproken.

Genereer het TLS-certificaat op de managementserver:

```bash
chmod +x generate-certificate.sh
./generate-certificate.sh
```

Start de applicatie:

```bash
podman-compose up -d --build
podman ps
podman-compose logs -f
```

Open het dashboard op:

`https://192.168.50.59:8080`

De browser waarschuwt bij het eerste bezoek omdat het certificaat zelfondertekend is. Voor een labomgeving kun je het certificaat `certs/server.crt` op je beheercomputer importeren als vertrouwd certificaat. Deel nooit `certs/server.key`.

Port mapping: `8080:5000` betekent hostpoort 8080 naar containerpoort 5000. Flask blijft dus op 5000 luisteren; browser en agents gebruiken 8080.

## 2. Linux-agent

Kopieer `agents/linux_agent.py` en het publieke certificaat `certs/server.crt` naar dezelfde map op de Linux-client als `server.crt`. Installeer Python en dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install requests psutil
python3 linux_agent.py
```

De standaard URL is `https://192.168.50.59:8080/api/monitor` en de standaard token is `supercooletoken`. Je kunt de URL overschrijven met `MONITOR_SERVER_URL`. De certificaatcontrole staat aan en mag niet worden uitgezet.

## 3. Windows-agent

Kopieer `agents/windows_agent.ps1` naar de Windows-client. Kopieer `certs/server.crt` van de managementserver naar de Windows-client en importeer het certificaat als vertrouwd certificaat voor de lokale computer, bijvoorbeeld in een PowerShell-sessie als Administrator:

```powershell
Import-Certificate -FilePath .\server.crt -CertStoreLocation Cert:\LocalMachine\Root
```

Voer daarna de agent uit:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\windows_agent.ps1
```

De Windows-agent gebruikt dezelfde URL, token en HMAC-SHA256-procedure.

## 4. Gebruikersbeheer

Log in met de `ADMIN_USERNAME` en `ADMIN_PASSWORD` die je in `.env` hebt gezet. Open daarna **Gebruikersbeheer** om viewer- of adminaccounts aan te maken of te verwijderen. Een viewer kan het dashboard bekijken; alleen admins kunnen gebruikers beheren.

## 5. Database en controle

De SQLite-database staat in het persistente volume op `/data/monitoring.db`. Controleer de container en logs:

```bash
podman ps
podman-compose logs --tail=100
podman exec -it automation-monitoring ls -l /data
```

Stoppen zonder database te verwijderen:

```bash
podman-compose down
```

Gebruik `podman-compose down -v` niet als je de database wilt behouden.

## Opdracht-1 bewijs

Maak zelf screenshots of een korte video van:

1. Het inlogscherm en het dashboard na inloggen.
2. Gebruikersbeheer met een viewer- en adminaccount.
3. De HTTPS-adresbalk en het geïmporteerde certificaat.
4. De agentcode met tokenheaders, HMAC-SHA256, timestamp en nonce.
5. Een geslaagde agentmeting in het dashboard.
6. Een mislukte POST zonder geldige handtekening, met HTTP 401.

Test een geweigerde request door een POST naar `/api/monitor` te doen zonder de vier agentheaders. De server hoort `401 Unauthorized` terug te geven.

## Opdracht-2 modules en documentatie

De eigen module `monitoring/security.py` groepeert gebruikersauthenticatie, HMAC-aanmaak en requestvalidatie. `monitoring/database.py` groepeert databaseverbindingen, schema-initialisatie, opslag en noncecontrole. Beide modules hebben module- en functiedocstrings.

Documentatie staat in `docs/module_documentation.txt` en kan opnieuw worden gegenereerd met:

```bash
python -m pydoc monitoring.security > docs/security_pydoc.txt
python -m pydoc monitoring.database > docs/database_pydoc.txt
```

Voor Canvas kun je `docs/module_documentation.txt`, `docs/security_pydoc.txt` en `docs/database_pydoc.txt` inleveren.


## Real-time grafieken

Het dashboard toont per agent een grafiek voor CPU- en geheugengebruik en een aparte grafiek voor schijfgebruik. De grafieken worden server-side met Matplotlib gemaakt op basis van de laatste 60 metingen uit SQLite. De dashboardpagina ververst de afbeeldingen automatisch elke 5 seconden. De grafieken zijn alleen zichtbaar voor ingelogde gebruikers.

Na het bijwerken van de bestanden moet de container opnieuw gebouwd worden:

```bash
podman-compose down
podman-compose up -d --build
```

De webinterface blijft bereikbaar via `https://192.168.50.59:8080`; Compose stuurt poort 8080 door naar Flask-poort 5000 in de container.
