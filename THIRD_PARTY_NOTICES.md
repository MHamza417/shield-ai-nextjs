# Third-party notices

DPO Shield uses independently licensed dependencies. Their copyrights, license terms and attribution requirements remain in effect.

- Next.js, React and React DOM: MIT; direct package notices in `docs/licenses/`.
- lucide-react: ISC and incorporated icon notices; see `docs/licenses/lucide-react.txt`.
- Frontend package versions and declared licenses: `artifacts/frontend-licenses.json`; exact dependency graph: `frontend/package-lock.json`.
- Python dependency versions, declared licenses and upstream URLs: `artifacts/dependency-licenses.json`.
- Engine/container/API licensing and release obligations: `docs/LICENSING.md`.

Docker images and proprietary executables are not shipped. Greenbone, Wazuh, ZAP, ClamAV, MySQL, Valkey, Nginx, Mailpit, Juice Shop and WebGoat are fetched separately by the operator under their respective terms. Optional commercial connectors do not include or grant a license to Tenable or Burp DAST.

The legacy Bootstrap/htmx bundle is no longer included. Do not remove upstream notices when redistributing installed dependencies. Review actual upstream license texts and dependency/container notices before selling or distributing a combined product.
