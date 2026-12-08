# Metodología de Trabajo y Uso de la IA

.. contents::
   :local:

1. Las "Reglas de Oro" del Proyecto
===================================
- **Sin evidencia no hay aprobación:** La IA nunca dice "está hecho". Nosotros ejecutamos los comandos y le pasamos la salida real. 
- **Leer antes de planificar:** Antes de pedirle a la IA que modifique un archivo, le pedimos que use `cat` o `grep` para ver el código actual.
- **Acabar lo acabado:** No se pasa al siguiente Hito (Milestone) sin que el actual tenga tests unitarios, integración, cobertura ≥85% (≥90% en cripto) y `clippy` limpio.
- **Copiar funcionalidad, no bugs:** Si el sistema original (Goldwarden Go) tiene un bug, lo documentamos y lo corregimos, no lo replicamos.

2. El Formato de Comunicación con la IA
=======================================
Cada tarea que se le asigna a la IA debe tener esta estructura estricta:
1. **Tarea:** Un título claro y conciso.
2. **Contexto:** Por qué se hace esto. Qué error se está arreglando o qué funcionalidad se añade.
3. **Acciones:** Una lista numerada paso a paso de qué archivos tocar y cómo. Sin código masivo. Solo instrucciones precisas.
4. **Restricciones:** Qué NO debe tocar. (Ej. "No modifiques `sw-crypto`", "No añadas dependencias sin justificar").
5. **Criterio de cierre:** Los comandos exactos (`cargo test`, `cargo llvm-cov`) que deben pasar para que el trabajo se considere terminado.

3. Gestión de la IA y "Alucinaciones"
=====================================
- **La IA duplica bloques:** Al pedirle que edite documentos largos (como `.md`), tiende a duplicar secciones. **Solución:** Usar `cat >> archivo << 'EOF'` (append atómico) o revisar el `git diff` real (no el `--stat`).
- **La IA a veces se equivoca de tarea:** Si le pasas el contexto A, puede responder con la tarea B. **Solución:** Verificar siempre con `grep` si el cambio realmente se aplicó antes de hacer commit.
- **Métricas infladas:** La IA a veces dice "cobertura superada" midiendo el archivo de test entero. **Solución:** Verificar siempre la cobertura de producción pura.

4. El Flujo de Git (Commit y Push)
==================================
Nunca le decimos a la IA "haz commit y push". El flujo es:
1. La IA modifica los archivos.
2. Tú (el humano) ejecutas `git status --short` y `git diff --stat` y verificas que solo se tocaron los archivos autorizados.
3. Tú ejecutas los tests reales (`cargo test --workspace --exclude sw-gui`).
4. Tú añades los archivos (`git add ...`) y haces el commit con un mensaje descriptivo (la IA te lo propone).
5. Tú haces `git push`.