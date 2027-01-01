# Pruebas de uso de api.auth

La ejecución habitual reproduce operaciones de personas y servicios que consumen la API. Un caso comprueba el efecto que puede observar el siguiente cliente. Por ejemplo, después de retirar el acceso a un proyecto, la sesión de ese proyecto deja de validar y la sesión del usuario en otro proyecto sigue funcionando.

## Ejecución

Desde la raíz del repositorio, con Docker y `.env.test` configurado para pruebas, ejecuta el [script](../../scripts/run-e2e.sh) que corresponda.

| Comando | Alcance |
| --- | --- |
| `bash scripts/run-e2e.sh` | Flujos de aplicación de [tests/e2e](../../tests/e2e) |
| `bash scripts/run-e2e.sh --target tests/e2e/test_contacts.py` | Activación, cambio del correo principal y recuperación |
| `bash scripts/run-e2e.sh --real-db` | Integraciones marcadas con `real_db`, incluidas las de persistencia y las de proveedores con dependencias simuladas |
| `bash scripts/run-e2e.sh --all` | Todas las E2E de aplicación y las integraciones con base de datos, para combinar cobertura |
| `bash scripts/run-test-batches.sh` | Unitarias, integraciones sin `real_db` y comprobaciones estáticas en el host |

Los tres modos de Docker excluyen las [pruebas opcionales de proveedores](../../tests/providers). Se mantienen separadas la prueba de vinculación local de Patreon con datos simulados y las comprobaciones manuales con servicios externos. El recorrido de aplicación nunca necesita credenciales de terceros.

Cada ejecución de Docker reemplaza los resultados anteriores en `test-results/e2e/`. Consulta `summary.txt` para ver la selección, los contadores `application_tests` y `real_db_tests` y el estado final `wrapper_status`. Los detalles están en `pytest.log`, los informes JUnit y `html/index.html`. Un caso omitido, un informe vacío o un fallo de limpieza hacen fallar la ejecución. La cobertura de código abarca todo `src`, incluidos adaptadores y tareas de sincronización externas. Ese porcentaje no mide cuántos flujos de usuario se han probado.

## Entorno

El [proyecto de Compose](../../docker-compose.test.yml) usa una red interna sin puertos publicados. Se crea el esquema de MySQL con los procedimientos y disparadores del proyecto. Los archivos se ejecutan en serie y comparten la base desechable. Cada archivo arranca [Uvicorn con HTTPS](../../tests/e2e/conftest.py) en el contenedor de pruebas con un certificado temporal, inicia el ciclo de vida de FastAPI y comienza con Redis vacío. Los límites por IP y las sesiones de un archivo quedan aislados de los demás. Usa el script para conservar esa separación.

La instalación crea el primer usuario raíz con una contraseña aleatoria. Las demás cuentas, sesiones, proyectos, roles y permisos se crean a través de la API. La preparación de facturación carga el registro local de proveedores desactivados mediante el script de instalación. El SDK se obtiene de las dependencias de la imagen.

Cuando el usuario necesita un enlace, se procesa la cola con el trabajador de correo de la aplicación y se lee el mensaje recibido por Mailpit. Se comprueban las acciones que permite realizar ese enlace. La entrega en un buzón de Internet queda fuera del alcance.

## Cobertura por riesgo

| Área y ejemplos | Resultado que debe observar el cliente |
| --- | --- |
| [Sesiones](../../tests/e2e/test_sessions.py) | Registrar con y sin acceso, entrar, renovar, rechazar una renovación repetida, cambiar de proyecto, perder acceso y cerrar solo la sesión correspondiente. |
| [Cuenta](../../tests/e2e/test_accounts.py) y [correo](../../tests/e2e/test_contacts.py) | Distinguir la sesión que cambia la contraseña de las demás, bloquear y reactivar cuentas, verificar direcciones, cambiar la principal y recuperar por enlace personal o administrativo. Comprobar que un enlace usado no vuelve a cambiar la contraseña. |
| [Administración](../../tests/e2e/test_administration.py) y [directorio](../../tests/e2e/test_directory.py) | Crear administradores y consumidores, limitar vistas y escrituras por proyecto, comprobar altas y bajas de permisos, búsquedas, paginación, auditoría y operaciones por lotes. Una denegación previa al lote deja el grupo intacto. |
| [Operaciones](../../tests/e2e/test_operations.py) | Mantener sesiones tras una limpieza de caché mediante renovación, sustituir los proyectos de un administrador, crear otro operador y comprobar las protecciones de borrado. |
| [Grupos y auditoría](../../tests/e2e/test_management.py) | Seguir la pertenencia desde ambos tipos de grupo. Verificar el registro de una operación y su exportación, así como qué datos ve cada usuario. |
| [Permisos](../../tests/e2e/test_permissions.py) y [catálogo de roles](../../tests/e2e/test_role_catalog.py) | Distinguir el catálogo de una concesión efectiva. Retirar una fuente de permisos conserva las demás. Delegar la gestión de roles no da autoridad para crear proyectos. |
| [Claves API](../../tests/e2e/test_keys.py) | Comprobar propiedad, límites del administrador y permiso adicional para crear claves ajenas. Una clave revocada ya no autentica. |
| [Servicios internos](../../tests/e2e/test_service_client.py) | Compartir el cliente HTTP sin mezclar sesiones, validar claves, distinguir al usuario del servicio delegado y recuperar el mismo recibo al repetir una solicitud de correo. Seguir el estado de un aviso de créditos sin incluir mensajes de otros tipos. |
| [OAuth y MCP propios](../../tests/e2e/test_mcp_oauth.py) | Descubrir el recurso, autorizar, consentir, canjear el código, usar solo las herramientas concedidas, renovar y revocar. El cliente lee la redirección sin visitar el sitio externo. |
| [Configuración local](../../tests/e2e/test_local_configuration.py) | Administrar proyectos de facturación y catálogo local, guardar un borrador OAuth y sus vínculos, editar y revertir plantillas, consultar estadísticas según el tipo de cuenta. |

Para cambios de autorización, probar la operación permitida, el rechazo fuera de alcance y el efecto de retirar el permiso. Para operaciones con efectos persistentes, leer el resultado desde otra solicitud o sesión. Los casos de infraestructura, las pruebas con dobles y los contratos de terceros se mantienen en [integración](../../tests/integration).

## Límites

Las operaciones de archivar un proyecto y transferir su propiedad están reservadas en el [contrato de proyectos](../../src/routes/projects.py). La prueba verifica que el consumidor obtenga 403, que la solicitud autorizada devuelva 501 y que siga vigente el acceso anterior. Esas operaciones todavía no realizan el cambio.

El conjunto cubre los recorridos descritos. Quedan fuera el navegador y el panel web, el proxy del despliegue, las llamadas a modelos externos, las cuentas reales de Google o Patreon, la entrega externa, los pagos y la sincronización de proveedores. Tampoco demuestra todas las combinaciones de rutas, errores, estados históricos o concurrencia. Las pruebas de aplicación se amplían a partir de flujos verificados y contratos publicados en la [guía de uso](../USAGE/README.md).
