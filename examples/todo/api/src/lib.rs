//! The todo list's routes, written once: the server runs each body and the browser calls it.

doxa::prelude!();

route_key!(pub TodoKey { id: i32 });

/// What needs permission.
#[derive(Debug, Clone, Copy, Actions)]
#[actions(resource = "Todo", prefix = "todos")]
pub enum TodoAction {
    /// Clear finished todos.
    #[action(verb = delete)]
    Clear,
}

/// Something to do.
#[dto]
#[entity(key = TodoKey, actions = TodoAction)]
pub struct Todo {
    pub id: i32,
    pub title: String,
    pub done: bool,
}

/// A new todo; the form and the server check the same rule.
#[dto]
#[derive(garde::Validate)]
pub struct NewTodo {
    #[garde(length(min = 1, max = 80))]
    pub title: String,
}

/// Whether a todo is done.
#[dto]
pub struct SetDone {
    pub done: bool,
}

/// What can go wrong.
#[doxa::faults(common)]
#[dto]
#[derive(thiserror::Error, ApiError)]
pub enum TodoError {
    #[error("`{0}` is already on the list")]
    #[api(status = 409, code = "duplicate")]
    Duplicate(String),
}

/// Every route, behind the caller's role.
#[doxa::service(layers = caller)]
pub struct Api;

/// Everything on the list.
#[get("/api/todos")]
pub async fn list_todos(State(todos): State<Todos>) -> Result<Json<Vec<Todo>>, TodoError> {
    todos.list().await.map(Json)
}

/// Add a todo.
#[post("/api/todos")]
pub async fn add_todo(
    State(todos): State<Todos>,
    Valid(Json(new)): Valid<Json<NewTodo>>,
) -> Result<Json<Todo>, TodoError> {
    todos.add(new.title).await.map(Json)
}

/// Mark a todo done, or not.
#[patch("/api/todos/{id}")]
pub async fn set_done(
    State(todos): State<Todos>,
    Path(id): Path<i32>,
    Json(set): Json<SetDone>,
) -> Result<Json<Todo>, TodoError> {
    todos.set_done(id, set.done).await.map(Json)
}

/// Remove every finished todo. Admins only.
#[delete("/api/todos/done", touches = [Todo])]
pub async fn clear_done(
    _: Grant<Cap<todo_action::Clear>>,
    State(todos): State<Todos>,
) -> Result<StatusCode, TodoError> {
    todos.clear_done().await?;
    Ok(StatusCode::NO_CONTENT)
}
