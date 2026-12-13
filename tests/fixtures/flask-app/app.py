from flask import Flask, render_template_string, request, send_file, send_from_directory

app = Flask(__name__)
app.secret_key = "dev"


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    return render_template_string(f"<h1>Hello {name}</h1>")


@app.route("/download")
def download():
    path = request.args["path"]
    return send_file("files/" + path)


@app.route("/download-safe")
def download_safe():
    return send_from_directory("files", request.args["name"])


if __name__ == "__main__":
    app.run(debug=True)
