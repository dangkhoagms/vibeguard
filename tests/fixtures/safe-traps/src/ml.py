import ast
model.eval()
cfg = ast.literal_eval(text)
cur.execute("SELECT * FROM users WHERE id = %s", (uid,))
