# ProjetWebLog

Application web d'analyse de logs (Apache/SSH) developpee en Python/Flask dans le cadre du module de programmation Python (L3 Genie Logiciel).

Ce projet met en oeuvre une chaine complete:
- ingestion ETL de fichiers de logs,
- stockage MySQL,
- couche DAO + Services,
- visualisation via dashboards web (Chart.js).

## Quick Summary (EN)

Academic Python project focused on end-to-end log analytics.
It parses Apache/SSH/error logs, stores normalized data in MySQL, and exposes dashboards for web traffic, security events, GeoIP distribution, and error monitoring.
The codebase highlights layered architecture (Controller/Service/DAO), SQL aggregation, and operational data visualization.

## Objectifs Pedagogiques

- Structurer une application Python en couches (Controller/Service/DAO/Model).
- Manipuler des logs heterogenes (access, security, error).
- Produire des indicateurs de supervision et de securite.
- Integrer une geolocalisation IP (GeoLite2).

## Captures d'Ecran

Espace reserve pour ajouter plus tard des captures des dashboards.

- [Screenshot 1 - Accueil](#)
- [Screenshot 2 - Web Dashboard](#)
- [Screenshot 3 - Security Dashboard](#)
- [Screenshot 4 - GeoIP Dashboard](#)
- [Screenshot 5 - Error Dashboard](#)

- Dashboard Web (`/web`): requetes, visiteurs uniques, ressources statiques, referers, distribution horaire.
- Dashboard User-Agent (`/user-agent`): repartition navigateurs et OS.
- Dashboard Security (`/security`): echecs SSH par IP/pays, tendances temporelles.
- Dashboard GeoIP (`/geoip`): liste geolocalisee d'IPs et repartition par pays.
- Dashboard Error (`/error`): volumetrie des erreurs par niveau/PID.

## Fonctionnalites

- Dashboard Web (`/web`): requetes, visiteurs uniques, ressources statiques, referers, distribution horaire.
- Dashboard User-Agent (`/user-agent`): repartition navigateurs et OS.
- Dashboard Security (`/security`): echecs SSH par IP/pays, tendances temporelles.
- Dashboard GeoIP (`/geoip`): liste geolocalisee d'IPs et repartition par pays.
- Dashboard Error (`/error`): volumetrie des erreurs par niveau/PID.

## Stack Technique

- Backend: Python, Flask
- Base de donnees: MySQL
- Frontend: HTML/Jinja2, Chart.js
- Parsing/ETL: regex, `user-agents`, `geoip2`

## Structure du Projet

```text
controller.py          # Routes Flask et composition des services
dal.py                 # ETL: extraction, transformation, chargement
model.py               # Entites metier
DAO/                   # Acces base de donnees
Services/              # Logique metier
templates/             # Vues HTML (dashboards)
static/                # Assets statiques
files/                 # Echantillons de logs
wsgi.py                # Point d'entree WSGI
```

## Prerequis

- Python 3.10+
- MySQL 8+
- Fichier GeoIP: `GeoLite2-City.mmdb`

Note: les fichiers de logs bruts et la base GeoIP volumineuse sont conserves localement pour garder le depot GitHub leger.
Pour executer l'ETL, placer les fichiers necessaires dans `files/` et a la racine du projet selon la configuration locale.

## Installation

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux/macOS
# source .venv/bin/activate

pip install -r requirements.txt
```

## Configuration

La connexion MySQL est configuree par variables d'environnement:

- `DB_HOST` (defaut: `localhost`)
- `DB_USER` (defaut: `root`)
- `DB_PASSWORD` (defaut: vide)
- `DB_NAME` (defaut: `log_analysis_db`)

Exemple PowerShell:

```powershell
$env:DB_HOST="localhost"
$env:DB_USER="root"
$env:DB_PASSWORD="votre_mot_de_passe"
$env:DB_NAME="log_analysis_db"
```

## Initialisation des Donnees (ETL)

Le script `dal.py` charge les fichiers de logs de `files/` vers MySQL.

```bash
python dal.py
```

Variables utiles pour `dal.py`:
- `BASE_DIR`: repertoire des fichiers logs (defaut: `./files`)
- `GEOIP_DB_PATH`: chemin vers `GeoLite2-City.mmdb`

## Lancement de l'Application

```bash
python wsgi.py
```

Application disponible sur `http://127.0.0.1:5000`.

## Competences Demontrees

- Conception d'architecture Python modulaire (DAO/Service).
- ETL sur logs systeme et web.
- SQL analytique (groupements, tendances, agregations).
- Visualisation de donnees operationnelles.
- Premier niveau d'analyse securite (tentatives SSH, anomalies).

## Limites Actuelles

- Pas de tests automatises.
- Authentification absente (app de demo locale).
- Connexions DB non mutualisees (pas de pooling).
- Traitement ETL non idempotent (risque de doublons selon chargements).

## Pistes d'Amelioration

- Ajouter une suite de tests (`pytest`) pour DAO/Services/parsers.
- Ajouter des index SQL et contraintes d'unicite.
- Rendre l'ETL idempotent (hash des logs, upsert).
- Ajouter une gestion de logs applicatifs (`logging`) et des erreurs HTTP.
- Dockeriser l'application (Flask + MySQL) pour un setup reproductible.

## Contexte Academique

Projet realise en 2024, en 3eme annee de Licence Genie Logicielle.
L'objectif principal est pedagogique: appliquer les fondamentaux Python, SQL et architecture logicielle sur un cas concret d'observabilite.

