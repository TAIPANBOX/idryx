Feature: An event in an agent's name is no proof that the agent is attested

  An organisation declares that an agent is bound to a workload, and a process says
  that it is that agent. Any line on the bus under the agent's name, written by
  anybody, used to take the finding away.

  Scenario: only a checked credential takes the finding away
    Given an agent whose Passport declares a binding, and a process that claims its name
    When a bus file names the agent in an event
    Then the finding goes only if the plane that wrote the event had checked the agent's credential
  # @test:TestOnlyACheckedCredentialSaysTheAgentIsAttested

  Scenario: the same from the database, whatever was loaded first
    Given the same events loaded into Postgres before and after others of the agent
    When the detectors read the graph back
    Then they answer as they do from the files
  # @test:TestOnlyACheckedCredentialSaysTheAgentIsAttestedOverPostgres
