//! The todo list's one page.

use doxa::client::layer::bearer;
use doxa::ui::prelude::*;
use doxa::ui::{form, Field};
use todo_api::*;

static ADMIN: Singleton<bool> = Singleton::new(|| false);

/// Everything the browser runs, ready to mount.
pub fn app() -> App {
    App::new(Router::new().page::<Home>())
}

#[doxa::start]
fn start() {
    layers().push(bearer(token));
    app().mount("#app");
}

/// The role, which stands in for a real token.
pub fn token() -> Option<String> {
    ADMIN.get().then(|| "admin".to_owned())
}

#[page("/")]
async fn Home() -> Result<View> {
    title("Todo");
    let todos = list_todos().await?;
    let clear = action(async |_: ()| Ok(clear_done().await?));
    Ok(view! {
        <main>
            <h1>"Todo"</h1>
            <AddTodo/>
            <ul>
                {todos.iter().map(|t| view! {
                    <Row key={t.id} todo={t.clone()}/>
                }).collect::<View>()}
            </ul>
            <footer>
                <Can cap={todo_action::Clear}>
                    <button disabled={clear.pending()} on:click={move |_| clear.run(())}>
                        "Clear finished"
                    </button>
                </Can>
                <AdminSwitch/>
            </footer>
        </main>
    })
}

/// Checks the server's own rule as you type.
#[component]
fn AddTodo() -> View {
    let form = form(NewTodo {
        title: String::new(),
    })
    .rules(add_todo::check);
    let title = Field::new(form, "title", |t: &NewTodo| &t.title, |t| &mut t.title);
    let add = form.submit(async move |new: NewTodo| {
        add_todo(new).await?;
        form.reset();
        Ok(())
    });
    view! {
        <form on:submit={add.handler()}>
            <input aria-label="New todo" placeholder="What needs doing?" bind:value={title}/>
            <button disabled={add.pending()}>"Add"</button>
        </form>
        {title.error().map(|e| view! { <p class="error">{e}</p> })}
        {add.error().map(|e| view! { <p class="error">{e.to_string()}</p> })}
    }
}

#[component]
fn Row(todo: Todo) -> View {
    let key = TodoKey { id: todo.id };
    let done = !todo.done;
    let toggle = action(async move |_: ()| Ok(set_done(key.id, SetDone { done }).await?));
    view! {
        <li class:done={todo.done}>
            <label>
                <input
                    type="checkbox"
                    prop:checked={todo.done}
                    on:change={move |_| toggle.run(())}
                />
                {&todo.title}
            </label>
        </li>
    }
}

#[component]
fn AdminSwitch() -> View {
    let admin = ADMIN.get();
    let switch = move |_| {
        // Ending the session drops what the old role fetched, and resets `ADMIN`.
        todo_api::service().end_session();
        ADMIN.set(!admin);
    };
    view! {
        <button class="quiet" on:click={switch}>
            {if admin { "Stop being admin" } else { "Become admin" }}
        </button>
    }
}
