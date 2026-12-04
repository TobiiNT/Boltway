// The credential broker, as a process.
//
// Everything is in BrokerHost so that the tests start the same wiring this file starts, rather
// than a copy of it that agrees for about a month. What is here is the part a test cannot share:
// building the web application and running it.

using Boltway.Broker.Host;

var builder = WebApplication.CreateBuilder(args);

BrokerHost.AddServices(builder.Services, builder.Configuration);

var app = builder.Build();

BrokerHost.Configure(app);

await app.RunAsync();
