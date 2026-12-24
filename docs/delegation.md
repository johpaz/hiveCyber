# Delegacion coordinator->worker

## Resumen

Caelum (coordinador) descompone la mision del operador en sub-tareas y delega cada una a un worker especializado. Las sub-tareas independientes se delegan en paralelo (mismo turno). El coordinador termina su turno tras delegar; el DispatchLoop background ejecuta los worker tasks; al cerrar el grupo, un turno `[Sistema]` se reinyecta al coordinador con las entregas para integrar.

## Flujo completo

```
1. User -> "Escanea 10.0.0.0/24 y reporta hallazgos"

2. Caelum (agent loop) -> tool_call: task_delegate(worker_id="recon_operator",
                                                   task_description="...",
                                                   acceptance=[{id:"recon_coverage", checkTool:"recon_coverage"}])

3. TaskDelegate.execute -> TaskDelegateBackend.create_task:
   a. TaskDoc (status:pending, acceptance, worker_id, task_description, delegation_group_id=<turn_id>)
   b. DurableQueue.enqueue(lane:"task:<id>", type:"worker_task", payload={workerId, taskDescription, taskId, ...})
   c. return {ok:true, task_id, job_id, worker_id, status:"queued"}

4. Caelum recibe el resultado -> decide delegar otra sub-tarea en el mismo turno (paralelo)
   - puede hacer multiples task_delegate en una sola iteracion
   - termina su turno y le dice al user "delegando a worker X e Y..."

5. DispatchLoop (background, cada 500ms):
   a. aparta los trabajos interrumpidos (la tarea queda en "interrupted")
   b. WorkerPool del SDK reclama el siguiente trabajo y renueva su lease mientras corre
   c. WorkerTaskExecutor.execute:
      - load worker agent (recon_operator) desde HiveDB
      - verificar enabled (auto-pause strict)
      - expand tool_allowlist contra ToolRegistry::filter_by_allowlist
      - runAgentIsolated (LLM call + tool calls con tools restringidas)
      - run_acceptance_checks (deterministic, sin LLM)
        - Failed -> increment_harmful, task->"blocked", retour {ok:false}
        - Passed/Unchecked -> increment_helpful, task->"completed" (progress 100)
   d. cierra el trabajo (completado o fallido) -> terminal hooks

6. DelegationGroupManager detecta grupo completo (done+failed >= total)
   - reinyecta turno `[Sistema]` al coordinador con deliveries del grupo

7. Caelum recibe turno sintetico:
   - cada delivery tiene {content, evidence, checks, status}
   - juzga criterios no deterministas (que checkTool no cubrio)
   - puede hacer task_revise para criterios fallidos (pendiente)
   - integra todo en una respuesta final al user
```

## Estructuras HiveDB

### TaskDoc (`store/collections.rs`)

```rust
pub struct TaskDoc {
    pub id: String,
    pub status: String,           // pending, running, completed, blocked, failed, interrupted, acceptance_*
    pub delegation_group_id: String,
    pub catalog_agent_id: Option<String>,
    pub worker_id: String,
    pub task_description: String,
    pub acceptance: Vec<AcceptanceCriterion>,
    pub job_id: Option<String>,
    pub run_id: Option<String>,
    pub thread_id: Option<String>,
    pub progress: Option<u8>,
    pub delivery: Option<serde_json::Value>,
    pub created_at: String,
    pub updated_at: String,
}
```

### JobDoc

```rust
pub struct JobDoc {
    pub id: String,
    pub lane: String,             // "task:<task_id>" para worker_task, "session:<id>" para chat_turn
    pub job_type: String,         // chat_turn, worker_task, goal_run
    pub status: String,           // pending, running, completed, failed, cancelled, interrupted
    pub priority: i32,
    pub payload_json: Option<Value>,
    pub run_id: Option<String>,
    pub attempts: u32,
    pub max_attempts: u32,        // default 2
    pub not_before: Option<String>, // para backoff retry
    pub boot_id: Option<String>,
    pub lease_expires_at: Option<String>,
    pub result_json: Option<Value>,
    pub error: Option<String>,
    pub retry_count: u32,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}
```

### DelegationGroup

```rust
pub struct DelegationGroup {
    pub turn_id: String,
    pub agent_id: String,         // coordinator agent_id
    pub thread_id: String,
    pub task_ids: Vec<String>,
    pub completed: Vec<String>,
    pub failed: Vec<String>,
}
```

## DurableQueue (`core/src/harness/durable_queue.rs`)

Usa la cola durable del SDK (`hive-agent-core`, feature `harness`) sobre la misma base HiveDB: reclamar,
renovar y cerrar un trabajo son cambios atómicos y solo lo cierra quien lo tiene. Lease de 2 min, renovado
mientras el trabajo corre; un trabajo a la vez; se conservan hasta 10.000 y luego se borran los terminados
más antiguos.

**Trabajos interrumpidos.** Si el proceso cae (o el equipo se suspende) con un trabajo a medias, este pudo
haber tocado ya un objetivo: no se repite solo. Su tarea pasa a `interrupted`, no bloquea a las demás, y el
coordinador no puede relanzarla con `task_revise`. Decide el operador:

- panel, Runs → Tareas delegadas: *Relanzar* o *Descartar*;
- API: `POST /api/tasks/:id/retry` (exige política activa) y `POST /api/tasks/:id/discard`;
- CLI, con el gateway parado: `hivecyber tasks list --status interrupted`, `tasks retry <id>`, `tasks discard <id>`.

Las dos decisiones se auditan. Al descartar desde el panel o la API se avisa al coordinador; desde la CLI no,
porque no hay ninguno en marcha.

**Cola anterior.** Al abrirla por primera vez se importa la colección `jobs`: lo que no había empezado se
encola; lo que sí, queda en `interrupted`. Los trabajos terminados se quedan allí como historial.

## WorkerTaskExecutor (`core/src/harness/executors.rs`)

1. Cargar la tarea y el worker; verificar que está habilitado.
2. Expandir `tool_allowlist` contra `ToolRegistry`.
3. Bucle LLM + tools y `run_acceptance_checks`.
4. Failed → `increment_harmful`, tarea `blocked`; Passed → `increment_helpful`, tarea `completed`; sin
   verificar → `acceptance_*`.

Un error (modelo caído, worker deshabilitado…) deja la tarea en `failed` con el motivo como entrega.

## DispatchLoop (`core/src/harness/dispatch_loop.rs`)

Tarea en segundo plano de `chat`, `run`, `resume`, `daemon` y el gateway: cada 500 ms ejecuta los trabajos
pendientes con el `WorkerPool` del SDK y cada 10 s limpia los `scratch/` de tareas terminadas.

## Lanes (serializacion FIFO)

Cada lane garantiza 1 concurrente:
- `task:<task_id>` — worker_task jobs
- `session:<session_id>` — chat_turn jobs (pendiente de usar)
- `goal:<run_id>` — goal_run jobs (pendiente)

Dentro de un lane: FIFO + priority (desc). Entre lanes: también de uno en uno por ahora.

## Retries

El proveedor ya reintenta las llamadas al modelo (conexión, 429, 503). Un trabajo que falla no se repite
entero, porque volvería a ejecutar sus tools: se avisa al coordinador, que puede usar `task_revise`.

## Terminal hooks

Registrables via `register_terminal_hook`:
```rust
queue.register_terminal_hook(Arc::new(|payload, result| {
    // cuando un trabajo termina, bien o mal
}));
```

Usado por `DelegationGroupManager` para:
- `record_completion` o `record_failure` en el grupo
- detectar grupo completo -> reinyectar turno `[Sistema]` al coordinador (pendiente)

## Pendiente vs Hive TS

| Hive TS | hiveCyber Rust |
|---|---|
| `prepareDelegation` expande tool_allowlist + lease MCP + resolve model | Implementado (WorkerTaskExecutor) |
| `runAgentIsolated` worker | Implementado en executors.rs (loop inline) |
| `runAcceptanceChecks` determinista | Implementado (sin checkTool exec real, pendiente) |
| DelegationGroupManager | Implementado (create/register/record/is_complete) |
| Reinyeccion `[Sistema]`Coordinator | Pendiente (terminal hook declarado pero coordinador loop no lo consume) |
| `task_revise` (mismo thread) | Pendiente |
| `task_status` tool | Implementado (lee COL_TASKS) |
| `chat_turn` lane bypass global cap | Pendiente |
| `goal_run` executor | Pendiente |