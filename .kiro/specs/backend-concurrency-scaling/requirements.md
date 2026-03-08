# Requirements Document

## Introduction

The DCM pfSense APT Manager currently handles firewall operations (scans, baseline captures, enforcement, monitoring) synchronously and sequentially. With a growing number of managed firewalls, the application needs a concurrent backend architecture that can process multiple firewall operations in parallel without blocking the web interface or losing tasks. This feature introduces a thread pool executor, a persistent task queue, configurable concurrency settings, and a modular refactoring of the monolithic `app.py` into focused route modules — all while preserving the existing UI and firewall interaction logic unchanged.

## Glossary

- **Task_Queue**: A persistent, thread-safe queue that stores pending firewall operations (scans, enforcements, baseline captures, monitoring starts/stops) so that no operation is lost even if the application restarts.
- **Task_Executor**: A thread pool executor service that pulls tasks from the Task_Queue and runs them concurrently up to a configurable maximum number of worker threads.
- **Task**: A unit of work representing a single firewall operation (e.g., scan firewall X, enforce baseline on firewall Y). Each Task has a unique ID, a type, a target firewall ID, a status, timestamps, and a result payload.
- **Concurrency_Settings**: Application-level settings controlling the Task_Executor behaviour, including maximum worker threads, queue size limits, and task timeout values.
- **App_Module**: A discrete Python module within the web package that owns a specific domain of Flask routes (e.g., hardening routes, session routes, blocklist routes), extracted from the monolithic `app.py`.
- **Operation**: Any long-running firewall interaction such as a scan, baseline capture, or enforcement run.
- **Worker_Thread**: A thread within the Task_Executor pool that executes a single Task at a time.

## Requirements

### Requirement 1: Task Queue Service

**User Story:** As an operator managing many firewalls, I want all firewall operations to be queued so that no operation is lost or forgotten, even under heavy load.

#### Acceptance Criteria

1. THE Task_Queue SHALL accept new Tasks and persist them to disk so that pending tasks survive application restarts.
2. WHEN a Task is submitted to the Task_Queue, THE Task_Queue SHALL assign a unique identifier and record the submission timestamp.
3. WHEN a Task is submitted to the Task_Queue, THE Task_Queue SHALL set the Task status to "pending".
4. THE Task_Queue SHALL maintain task ordering using a first-in-first-out discipline.
5. WHILE the Task_Queue contains pending Tasks, THE Task_Executor SHALL dequeue and execute Tasks in submission order.
6. IF the Task_Queue reaches the configured maximum queue size, THEN THE Task_Queue SHALL reject new submissions and return a "queue full" error to the caller.
7. WHEN a Task completes (success or failure), THE Task_Queue SHALL update the Task status to "completed" or "failed" and record the completion timestamp and result.
8. THE Task_Queue SHALL support querying the current list of pending, in-progress, completed, and failed Tasks.

### Requirement 2: Thread Pool Executor

**User Story:** As an operator, I want multiple firewall operations to run in parallel so that scanning or enforcing baselines on one firewall does not block operations on other firewalls.

#### Acceptance Criteria

1. THE Task_Executor SHALL maintain a pool of Worker_Threads up to the configured maximum worker count.
2. WHEN a pending Task is available in the Task_Queue, THE Task_Executor SHALL assign the Task to an available Worker_Thread and set the Task status to "in_progress".
3. WHILE a Worker_Thread is executing a Task for a specific firewall, THE Task_Executor SHALL prevent a second Task of the same type from running concurrently on the same firewall.
4. WHEN a Task execution exceeds the configured task timeout, THE Task_Executor SHALL cancel the Task and set the Task status to "failed" with a timeout error.
5. IF a Worker_Thread encounters an unhandled exception during Task execution, THEN THE Task_Executor SHALL catch the exception, set the Task status to "failed", log the error, and return the Worker_Thread to the pool.
6. THE Task_Executor SHALL allow multiple different firewalls to have operations running simultaneously (e.g., firewall A scanning while firewall B enforces a baseline).

### Requirement 3: Concurrency Settings

**User Story:** As an administrator, I want to configure concurrency parameters so that I can tune the application for my hardware and number of firewalls.

#### Acceptance Criteria

1. THE Concurrency_Settings SHALL include a maximum worker thread count with a default value of 4 and a minimum value of 1.
2. THE Concurrency_Settings SHALL include a maximum queue size with a default value of 100 and a minimum value of 10.
3. THE Concurrency_Settings SHALL include a task timeout in seconds with a default value of 300 and a minimum value of 30.
4. WHEN the Concurrency_Settings are updated, THE Settings_Manager SHALL validate the new values against the defined minimums and maximums.
5. WHEN the Concurrency_Settings are saved, THE Task_Executor SHALL apply the new worker thread count without requiring an application restart.
6. THE Concurrency_Settings SHALL be persisted alongside existing application settings using the existing settings storage mechanism.

### Requirement 4: Non-Blocking API Endpoints

**User Story:** As an operator, I want firewall operations triggered from the UI to return immediately so that the web interface remains responsive while operations run in the background.

#### Acceptance Criteria

1. WHEN a scan is triggered via the API, THE API endpoint SHALL submit a scan Task to the Task_Queue and return immediately with the Task ID and a "pending" status.
2. WHEN a baseline capture is triggered via the API, THE API endpoint SHALL submit a baseline capture Task to the Task_Queue and return immediately with the Task ID and a "pending" status.
3. WHEN an enforcement is triggered via the API, THE API endpoint SHALL submit an enforcement Task to the Task_Queue and return immediately with the Task ID and a "pending" status.
4. WHEN a task status is requested via the API, THE API endpoint SHALL return the current status, progress information, and result (if completed) for the specified Task ID.
5. THE API endpoints SHALL preserve the existing response JSON structure so that the frontend receives data in the same format as before.
6. WHEN a Task completes, THE API status endpoint SHALL return the full result payload matching the format the frontend expects.

### Requirement 5: Per-Firewall Operation Isolation

**User Story:** As an operator, I want operations on one firewall to be fully isolated from operations on another firewall so that a failure or slowdown on one firewall does not affect others.

#### Acceptance Criteria

1. THE Task_Executor SHALL execute Tasks for different firewalls on separate Worker_Threads.
2. IF a Task for one firewall fails, THEN THE Task_Executor SHALL continue processing Tasks for other firewalls without interruption.
3. WHILE a long-running Task is executing for one firewall, THE Task_Executor SHALL continue to accept and execute Tasks for other firewalls.
4. THE Task_Executor SHALL maintain separate error counts per firewall so that repeated failures on one firewall do not affect the scheduling of Tasks for other firewalls.

### Requirement 6: Application Module Refactoring

**User Story:** As a developer, I want the monolithic app.py to be split into focused route modules so that the codebase is maintainable and each domain is isolated.

#### Acceptance Criteria

1. THE App_Module structure SHALL separate routes into domain-specific modules (e.g., hardening routes, session routes, blocklist routes, baseline routes, monitoring routes).
2. WHEN the application starts, THE Flask application SHALL register all App_Modules as Flask Blueprints.
3. THE refactored App_Modules SHALL preserve all existing URL paths and HTTP methods so that the frontend requires zero changes.
4. THE refactored App_Modules SHALL preserve all existing response formats and status codes.
5. THE core app.py SHALL contain only application initialisation, shared middleware, authentication setup, and Blueprint registration.

### Requirement 7: Thread Safety

**User Story:** As a developer, I want all shared state to be thread-safe so that concurrent operations do not corrupt data or cause race conditions.

#### Acceptance Criteria

1. THE firewall engine cache (the dictionary of MonitoringEngine instances) SHALL use thread-safe access patterns to prevent race conditions when multiple Worker_Threads access engines concurrently.
2. THE Task_Queue SHALL use thread-safe data structures for all read and write operations.
3. WHEN multiple Worker_Threads write to the change log for different firewalls, THE Change_Logger SHALL ensure writes do not interleave or corrupt log entries.
4. THE settings file read and write operations SHALL use file-level locking to prevent concurrent write corruption.

### Requirement 8: Graceful Shutdown

**User Story:** As an operator, I want the application to shut down cleanly so that in-progress operations complete and pending tasks are preserved.

#### Acceptance Criteria

1. WHEN the application receives a shutdown signal, THE Task_Executor SHALL stop accepting new Tasks.
2. WHEN the application receives a shutdown signal, THE Task_Executor SHALL wait up to 30 seconds for in-progress Tasks to complete before forcing termination.
3. WHEN the application shuts down, THE Task_Queue SHALL persist all pending and in-progress Tasks so they can be resumed on the next startup.
4. WHEN the application starts, THE Task_Queue SHALL reload any previously persisted pending Tasks and re-queue them for execution.

### Requirement 9: Task Observability

**User Story:** As an operator, I want to see the status of all queued and running operations so that I can monitor system health and diagnose issues.

#### Acceptance Criteria

1. THE API SHALL expose an endpoint that returns the current queue depth, number of active workers, and number of completed and failed tasks.
2. WHEN a Task transitions between states (pending, in_progress, completed, failed), THE Task_Queue SHALL log the transition with the Task ID, firewall ID, task type, and timestamp.
3. THE API SHALL expose an endpoint that returns the task history for a specific firewall, filtered by task type and status.
