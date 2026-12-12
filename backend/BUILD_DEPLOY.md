# Scénario B — Build Docker et déploiement Kubernetes

Les endpoints d'ingestion/analyse existants sont conservés. Après une analyse favorable, le pipeline permet :

- `POST /api/apps/{operation_id}/build` : exécute `docker build`, retient la référence taguée `IMAGE_PREFIX-{nom}:{12 premiers caractères operation_id}` ainsi que les logs/exit code dans `operation.source.build`.
- `POST /api/apps/{operation_id}/deploy` : crée ou met à jour un Deployment et un Service ClusterIP, puis vérifie le rollout jusqu'à `DEPLOYMENT_TIMEOUT_SECONDS`.
- `POST /api/apps/{operation_id}/build-deploy` : enchaîne les deux opérations.

Exemple de corps JSON pour deploy/build-deploy :
```json
{"namespace":"default","port":8080,"replicas":1}
```
Build :
```json
{"directory":"."}
```

## Configuration

Variables optionnelles :
- `DOCKER_BINARY` (défaut `docker`)
- `DOCKER_BUILD_TIMEOUT_SECONDS` (défaut `900`)
- `IMAGE_PREFIX` (défaut `observability`)
- `DEPLOYMENT_TIMEOUT_SECONDS` (défaut `180`)

## Pré-requis et limites de fonctionnement

- Le backend doit avoir accès à un Docker daemon (Docker CLI et socket/daemon).
- Le backend doit avoir les droits RBAC nécessaires pour lire namespaces et créer/patcher Deployments et Services.
- L'image taguée localement doit être accessible aux nodes Kubernetes. Pour un cluster distant, configurez un registry accessible et poussez l'image; ce module ne pousse pas automatiquement dans un registry.
- Le namespace doit déjà exister.
- Le port applicatif doit être précisé par l'utilisateur (défaut 8080); ce code ne déduit pas automatiquement le port du rapport d'analyse.
- L'API est authentifiée si `API_KEY` est configurée, conformément au fonctionnement existant.

L'image et les journaux de build sont enregistrés dans les métadonnées SQLite de l'opération. Les logs sont tronqués à 12 000 caractères afin de limiter leur stockage/réponse.
