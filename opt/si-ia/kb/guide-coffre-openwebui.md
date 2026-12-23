# Importer des identifiants dans le coffre SI-IA

Depuis un compte administrateur Open WebUI, on peut envoyer directement un JSON contenant un identifiant `si-api-*` et un champ de secret. Exemple :

```json
{
  "identifiant": "si-api-exemple",
  "url": "https://api.example.invalid",
  "username": "compte-technique",
  "password": "valeur-secrete"
}
```

Sans champ `secret`, le filtre chiffre tous les champs sauf `identifiant`. Si `secret` est présent, seule sa valeur est stockée ; elle peut être une chaîne ou un objet JSON. Pour importer plusieurs éléments dans un même message, utiliser l’enveloppe suivante, avec une à cinq entrées :

```json
{
  "si_auto_action": "enregistrer_identifiants",
  "credentials": [
    {"identifiant": "si-api-exemple", "secret": {"token": "valeur-secrete"}}
  ]
}
```

Les identifiants ne peuvent contenir que des minuscules, chiffres et tirets après le préfixe `si-api-`. Le filtre global `si_coffre_identifiants` reconnaît ces formats avant l’appel au modèle. Il remplace le message en mémoire, met à jour le message enregistré dans Open WebUI et vérifie sa suppression. Pour SQLite, il vérifie `secure_delete` puis effectue un checkpoint WAL ; si le nettoyage ne peut pas être confirmé, la requête ne poursuit pas vers le modèle. Seuls les comptes administrateurs peuvent déclencher l’import.

Un administrateur peut aussi transmettre un bloc texte sans JSON, avec un champ par ligne :

```text
Cible: hote-ou-service
Identifiant: compte-technique
Mot de passe: valeur-secrete
Identifiant coffre: si-api-alias-existant
```

`Identifiant coffre` est facultatif ; sans lui, le filtre crée un alias déterministe à partir du nom court de la cible et du compte. Le bloc est intercepté avant le modèle, puis masqué dans le message courant et l’historique avant l’import chiffré. Si une ligne de mot de passe est détectée mais que la cible ou le compte manque, le message est masqué et l’import refusé. L’import seul ne rattache pas un nouvel alias à une API ou à une cible distante : le connecteur ou le profil doit référencer cet alias. Pour une identité déjà configurée, préciser exactement son alias coffre.

Le coffre chiffre les credentials avec `systemd-creds`, recharge le connecteur et vérifie le renouvellement de son processus. L’audit conserve l’identifiant, l’acteur et l’empreinte chiffrée, jamais la valeur secrète. Ne coller des secrets que dans un JSON d’import ayant un identifiant `si-api-*` ou le marqueur d’action ci-dessus.

Tests reproductibles du filtre : `python3 /opt/si-ia/kb/tests/test_si_filtre_coffre.py -v`.

## Validation sur la station, 27 octobre 2026

Le filtre actif chargé depuis la base Open WebUI a été appelé avec un véritable fil sauvegardé et un identifiant de test à valeur aléatoire sans accès réel. Le message enregistré a été relu : la valeur était masquée. L'import a répondu « enregistrés et activation vérifiée ». Le fichier chiffré avait les droits 0600 ; son déchiffrement a été comparé par empreinte et le credential chargé dans l'espace de montage du nouveau processus `si-connecteurs` avait la même empreinte. Aucune valeur secrète n'a été imprimée.

Le test n'a pas sollicité le modèle ni une API d'infrastructure distante. Il valide le filtre installé, l'effacement du message courant vérifié par celui-ci, la passerelle 8108, le chiffrement et le chargement dans le service. Il ne prouve pas l'absence de la valeur dans d'anciennes sauvegardes ni la validité d'un véritable compte distant. Le fil de preuve est `a4805be8-0780-4fa4-a58b-334b8f876959`.

L'identifiant synthétique a été supprimé après vérification ; le drop-in systemd a été régénéré et comparé à son état précédent, identique. Les services `si-connecteurs` et `si-identifiants-api` sont actifs après nettoyage. Les cinq tests du filtre passent.

Un credential chiffré appartient au service, pas à une conversation : les connecteurs configurés peuvent le résoudre par sa référence `cred://si-api-…` lors d'appels ultérieurs. L'import seul n'enregistre pas automatiquement une cible ni ses routes API. Cette configuration doit exister pour que SI-AUTO utilise l'identifiant sans transmettre sa valeur au modèle. Les mots de passe écrits dans du texte libre hors du format d'import ne sont pas automatiquement enregistrés.
