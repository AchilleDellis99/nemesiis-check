# NemesIIS Check

**Scopri quali PC Windows della tua rete sono scoperti contro NemesIIS e IIS2Bleed. Doppio clic, e ogni PC ha il suo colore.**

### [⬇️ Scarica il programma (ZIP)](https://github.com/AchilleDellis99/nemesiis-check/archive/refs/heads/main.zip)

![Esempio di risultato: ogni PC ha una riga colorata con lo stato delle patch](docs/esempio.svg)

*Esempio semplificato, con PC inventati.*

- **Niente da installare:** funziona su Windows 10, 11 e Server 2016 o successivi.
- **Non tocca nulla:** legge le versioni installate, non modifica i PC e non prova ad attaccarli.
- **I dati restano da te:** i risultati non vengono inviati su Internet.

## 🚀 Come si usa

1. **Scarica** lo ZIP dal link qui sopra.
2. **Estrai tutto:** tasto destro sul file, poi *Estrai tutto*.
3. **Apri** la cartella estratta e fai doppio clic su `AVVIA.bat`.
4. **Premi** *Controlla questo PC* oppure *Controlla la rete*.

Con *Salva report* ottieni una pagina web o un file per Excel.

> [!NOTE]
> Windows può mostrare un avviso, perché il programma non è firmato. Prosegui solo se l'hai scaricato da questa pagina.

> [!IMPORTANT]
> Controlla solo reti tue o per cui hai il permesso.

## 🎨 Cosa vogliono dire i colori

| | Stato | Cosa fare |
|:---:|---|---|
| 🔴 | **VULNERABILE** | C'è il server web IIS e mancano patch. Aggiorna e riavvia **subito**, poi fai controllare il PC da un tecnico. |
| 🟡 | **DA AGGIORNARE** | Mancano patch, ma IIS non c'è o la parte vulnerabile non è attiva. Esegui Windows Update. |
| 🟡 | **DA RIAVVIARE** | Le patch ci sono. Riavvia il PC. |
| 🟢 | **OK** | Le patch per entrambe le falle ci sono. |
| ⚫ | **NON VERIFICATO** | Riga grigia: non è stato possibile leggere le patch. **Non vuol dire che sia sicuro.** |
| ⚪ | **ALTRO DISPOSITIVO** | Stampante, telefono, router o simile. Di solito si può ignorare. |

## 🤔 È quasi tutto grigio, perché?

Perché Windows non fa leggere le patch di un altro PC a chiunque. Dipende da dove sei:

- **Casa o piccolo ufficio:** è normale. Copia la cartella su una chiavetta e premi *Controlla questo PC* su ogni computer, partendo da quelli con scritto "PRIORITA' ALTA".
- **Azienda con un dominio:** avvia il programma con un utente amministratore di quei PC. Se restano grigi, la colonna *Dettagli* dice il motivo.

## 🐛 Le due falle

| | NemesIIS | IIS2Bleed |
|---|---|---|
| **Codice** | [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) | [CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705) |
| **Cosa rischi** | Un estraneo esegue programmi sul server, senza password | Un estraneo legge pezzi di memoria del server, anche chiavi segrete |
| **Dove si trova** | ASP.NET su .NET Framework, tramite IIS | HTTP.sys, con HTTP/2 e HTTP/3 |
| **Patch** | Aggiornamento **.NET Framework** dell'8/12/2026 | Aggiornamento **Windows** dell'8/12/2026 |

Sono **due aggiornamenti diversi e servono entrambi**. Fa eccezione Windows Server 2016, che non è interessato da IIS2Bleed.

## ⚠️ Cosa non può dirti

- **Se sei già stato violato.** La patch chiude la porta, ma non caccia chi è già entrato e non sostituisce le chiavi rubate (*machineKey*).
- **Se esistono patch più nuove.** I dati sono aggiornati al 13/12/2026.
- **Cosa c'è sui PC spenti** o che bloccano ogni connessione: non compaiono nell'elenco.

<details>
<summary><b>🔧 Dettagli per i tecnici</b></summary>

- **Requisiti:** Windows PowerShell 5.1, già incluso in Windows.
- **Verifica:** versione di `System.Web.dll` per NemesIIS, build di Windows per IIS2Bleed. Le soglie sono in cima a `src/NemesiisCheck.psm1`.
- **Lettura remota:** WinRM (porta 5985) oppure WMI, se il firewall dei PC li consente. *Usa un altro utente amministratore* funziona solo con WinRM.
- **Credenziali:** viaggiano solo con Kerberos, mai NTLM. Nome e versione di Windows si ottengono con una presentazione NTLM anonima sulle porte 445 o 135, senza utenti né password.
- **Ricerca di IIS in rete:** solo sulle porte 80 e 443.
- **IIS2Bleed:** i protocolli attivi non vengono esaminati. Per prudenza ogni IIS senza patch è rosso.
- **CVE-2026-105519:** se un PC con IIS non ha l'aggiornamento Windows del 10/12/2026 compare una nota su [quest'altra falla già sfruttata](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519). La nota non cambia il colore.
- **Test:** `powershell -ExecutionPolicy Bypass -File tests\Test.ps1`
- **Fonti:** i bollettini Microsoft collegati sopra e le [note di .NET Framework di dicembre 2026](https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update).

</details>
