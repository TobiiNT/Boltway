// The credential broker, as a process.
//
// Everything is in BrokerHost so that the tests start the same wiring this file starts, rather
// than a copy of it that agrees for about a month. What is here is the part a test cannot share:
// building the web application and running it.
//
// One exception runs before the server: the passkey commands (PasskeyCommands), which an operator
// runs on the host as `Boltway.Broker.Host enrol-passkey <subject>` and which exit without
// starting anything. They read the same environment the server does.

using Boltway.Broker.Host;

if (PasskeyCommands.IsCommand(args))
{
    var environment = new ConfigurationBuilder().AddEnvironmentVariables().Build();
    return await PasskeyCommands.RunAsync(args, environment, Console.Out, Console.Error);
}

var builder = WebApplication.CreateBuilder(args);

BrokerHost.AddServices(builder.Services, builder.Configuration);

var app = builder.Build();

BrokerHost.Configure(app);

await app.RunAsync();

return 0;
