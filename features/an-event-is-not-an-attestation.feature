Feature: An event in an agent's name is no proof that the agent is attested

  An organisation declares that an agent is bound to a workload, and a process says
  that it is that agent. Any line on the bus under the agent's name used to take the
  finding away.

  Scenario: only a checked credential takes the finding away
    Given an agent whose Passport declares a binding, and a process that claims its name
    When a bus file names the agent in an event
    Then the finding goes only if its producer records that it had checked the agent's credential
  # @test:TestOnlyACheckedCredentialSaysTheAgentIsAttested

  Scenario: the same from the database, whatever was loaded first
    Given the same events loaded into Postgres before and after others of the agent
    When the detectors read the graph back
    Then they answer as they do from the files
  # @test:TestOnlyACheckedCredentialSaysTheAgentIsAttestedOverPostgres

  Scenario: a file nothing declares does not vouch for a claim
    Given a process that names itself after an agent nobody has on record
    When one line in a file nothing declares names that agent
    Then the finding stays, and names that file
  # @test:TestAnUndeclaredFileDoesNotVouchForAClaim

  Scenario: removing what an undeclared file said does not vouch for the claim either
    Given such a file loaded into Postgres
    When the operator runs the statement idryx load prints for it
    Then the finding stays
  # @test:TestACleanUpDoesNotVouchForAClaim
