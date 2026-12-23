-- Graphe du SI EXEMPLE (si-graph) : base SQLite RECONSTRUCTIBLE ($SI_ROOT/60_INDEX/graphe/graphe.sqlite).
-- Reconstruite entièrement à chaque « si-graph construire » (fichier temporaire puis remplacement atomique) :
-- ne jamais la modifier à la main. Les requêtes récursives (impact, dépendances) utilisent WITH RECURSIVE.

-- Entités : identifiant stable <type>:<nom> ou <type>:<portée>:<nom> (ex. vm:app-01-vm, regle:fw01:680,
-- vlan:site-a:910, port:sw-acc-04:12, objet:fw01:adr:n_admin_it, gpo:<guid>, ou:entreprise.example/exemple/postes)
CREATE TABLE noeud (
  id          TEXT PRIMARY KEY,
  type        TEXT NOT NULL,                 -- site, vlan, sous-reseau, equipement, port, pare-feu, interface, regle, objet,
                                             -- serveur, poste, vm, hote, datastore, conteneur, job, depot-sauvegarde, gpo, ou,
                                             -- groupe, compte-service, application, certificat, actif, inconnu
  nom         TEXT NOT NULL,
  site        TEXT NOT NULL DEFAULT '',      -- site-a | site-b | sc | site-d | ''
  cloud_ok    INTEGER NOT NULL DEFAULT 0,    -- 1 si au moins une source « diffusion: cloud-ok » déclare l'entité
  attrs_ok    TEXT NOT NULL DEFAULT '{}',    -- attributs issus des sources cloud-ok (JSON)
  attrs_local TEXT NOT NULL DEFAULT '{}',    -- attributs issus des sources local (JSON) : jamais renvoyés à Claude
  extracteurs TEXT NOT NULL DEFAULT '[]'     -- extracteurs ayant déclaré l'entité (JSON), ex. ["vcenter","veeam"]
);
CREATE INDEX noeud_type ON noeud(type);
CREATE INDEX noeud_nom ON noeud(nom COLLATE NOCASE);

-- Relations orientées « src —rel→ dst ». Pour une relation de dépendance (dependance = 1), src DÉPEND DE dst :
-- vm —heberge_sur→ hote, regle —source→ objet, ou —applique→ gpo, compte —membre_de→ groupe, job —sauvegarde→ vm…
-- « impact de X » = parcours des relations de dépendance en remontant vers les src (qu'est-ce qui dépend de X).
CREATE TABLE lien (
  src        TEXT NOT NULL,
  rel        TEXT NOT NULL,
  dst        TEXT NOT NULL,
  dependance INTEGER NOT NULL DEFAULT 1,
  cloud_ok   INTEGER NOT NULL DEFAULT 0,     -- 1 si la relation provient d'une source cloud-ok
  attrs      TEXT NOT NULL DEFAULT '{}',
  source     TEXT NOT NULL DEFAULT '',       -- fichier d'origine (relatif à la base) ou « (dérivé) »
  PRIMARY KEY (src, rel, dst)
);
CREATE INDEX lien_dst ON lien(dst, dependance);
CREATE INDEX lien_src ON lien(src, dependance);
CREATE INDEX lien_rel ON lien(rel);

-- Fichiers lus à la dernière construction (un fichier en erreur n'empêche pas la construction)
CREATE TABLE fichier (
  extracteur  TEXT NOT NULL,
  rel         TEXT PRIMARY KEY,
  sha256      TEXT NOT NULL DEFAULT '',
  diffusion   TEXT NOT NULL DEFAULT '',
  noeuds      INTEGER NOT NULL DEFAULT 0,
  liens       INTEGER NOT NULL DEFAULT 0,
  note        TEXT NOT NULL DEFAULT '',      -- erreur, « ignoré : … »
  date_source TEXT NOT NULL DEFAULT ''
);

-- Libellés et sens des relations (copie de si_graph.RELATIONS, pour les requêtes manuelles)
CREATE TABLE type_relation (rel TEXT PRIMARY KEY, libelle TEXT NOT NULL, dependance INTEGER NOT NULL);

CREATE TABLE meta (cle TEXT PRIMARY KEY, valeur TEXT NOT NULL);
