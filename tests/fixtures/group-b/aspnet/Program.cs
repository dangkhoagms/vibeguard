var app = builder.Build();
app.UseDeveloperExceptionPage();
app.MapGet("/u", (string name, ShopDb db) => db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = '{name}'"));
app.Run();
