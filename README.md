# Controllo NemesIIS e IIS2Bleed

Un programma per Windows che ti dice, con un doppio clic, se i PC della tua rete sono protetti da **NemesIIS (CVE-2026-142748)** e **IIS2Bleed (CVE-2026-145705)**.

Non c'è nulla da installare. Il programma legge soltanto: non modifica i PC, non prova ad attaccarli e non manda dati su Internet.

## Come si usa

1. In questa pagina premi **Code → Download ZIP**.
2. Tasto destro sul file scaricato → **Estrai tutto**.
3. Apri la cartella estratta e fai doppio clic su **AVVIA.bat**. Se Windows mostra un avviso, è perché il file arriva da Internet e non è firmato: prosegui solo se l'hai scaricato da questa pagina.
4. Premi **Controlla questo PC** oppure **Controlla la rete**.

Controlla solo reti tue o per cui hai il permesso.

## Cosa significano i colori

| Colore | Stato | Cosa fare |
|---|---|---|
| Rosso | VULNERABILE | Ha il server web IIS e mancano patch. Aggiorna e riavvia **subito**, poi fai controllare il PC da un tecnico. |
| Giallo | DA AGGIORNARE | IIS non è installato, o la parte vulnerabile non è attiva, ma mancano patch. Esegui Windows Update. |
| Giallo | DA RIAVVIARE | Le patch ci sono, manca il riavvio. |
| Verde | OK | Patch presenti per entrambe le falle. |
| Grigio | NON VERIFICATO | È o sembra un PC Windows, ma non è stato possibile leggere le patch. **Non vuol dire che sia sicuro.** |
| Bianco | ALTRO DISPOSITIVO | Stampante, telefono, router, NAS o simile. Di solito si può ignorare. |

## Perché molti PC risultano grigi?

Windows non permette di leggere le patch di un altro PC senza autorizzazione. Senza autorizzazione il programma può mostrare solo nome e versione di Windows, e solo se il firewall di quel PC lo consente.

- **A casa o in un piccolo ufficio:** è normale. Copia la cartella su una chiavetta e usa **Controlla questo PC** su ogni computer. Inizia da quelli segnati "PRIORITA' ALTA".
- **In azienda con un dominio:** accedi a Windows con un utente amministratore dei PC e avvia il programma. Sui PC il firewall deve consentire WMI ("Strumentazione gestione Windows") oppure WinRM (porta 5985). L'opzione **Usa un altro utente amministratore** funziona solo con WinRM.

## Cosa controlla

| Falla | Componente | Rischio | Si corregge con | Come viene verificata |
|---|---|---|---|---|
| NemesIIS (CVE-2026-142748) | ASP.NET su .NET Framework, tramite IIS | Esecuzione di codice senza autenticazione | Aggiornamento .NET Framework dell'8/12/2026 | Versione di `System.Web.dll` |
| IIS2Bleed (CVE-2026-145705) | HTTP.sys (HTTP/2 e HTTP/3) | Lettura di memoria, con possibile fuga della machineKey | Aggiornamento cumulativo Windows dell'8/12/2026 | Build di Windows |

Sono **due aggiornamenti diversi**: servono entrambi. Windows Server 2016 non è interessato da IIS2Bleed.

Se un PC con IIS non ha l'aggiornamento Windows del 10/12/2026, compare anche una nota su CVE-2026-105519, un'altra falla IIS già sfruttata. La nota **non cambia il colore**.

## Limiti

- Dice se le patch ci sono, **non se un PC è già stato violato**. Le patch non rimuovono un intruso già entrato e non sostituiscono le machineKey già rubate.
- IIS2Bleed riguarda i siti su HTTP/2 o HTTP/3. Il programma non esamina i protocolli attivi e, per prudenza, segnala rosso ogni IIS senza patch.
- La ricerca in rete vede IIS solo sulle porte 80 e 443, e non trova i PC spenti o che bloccano ogni connessione.
- Le soglie sono scritte nel programma e aggiornate al 13/12/2026. Non controlla gli aggiornamenti usciti dopo.

## Per i tecnici

Serve Windows PowerShell 5.1, già incluso in Windows 10/11 e Server 2016 o successivi. Le credenziali viaggiano solo con Kerberos, mai NTLM. Per riconoscere nome e versione, il programma apre una presentazione NTLM anonima sulle porte 445 o 135, senza inviare utenti o password. Le soglie sono in cima a `src/NemesiisCheck.psm1`.

Test: `powershell -ExecutionPolicy Bypass -File tests\Test.ps1`

Fonti: [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748), [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519), [CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705), [aggiornamento .NET Framework di dicembre 2026](https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update).
