const { app } = require('@azure/functions');

const fetchInit = {
  headers: {
    "Accept": "application/dns-json"
  }
}

function translateType(typeInt) {
  switch (typeInt) {
    case 1:
      return "A"
    case 2:
      return "NS"
    case 5:
      return "CNAME"
    case 12:
      return "PTR"
    case 15:
      return "MX"
    case 16:
      return "TXT"
    case 28:
      return "AAAA"
    default:
      return typeInt
  }
}

async function getPTR(input) {
  if ("Answer" in input) {
    for (const answer of input.Answer) {
      if (answer.type == 1) {
        const ipArray = answer.data.split(".")
        const domain = `${ipArray[3]}.${ipArray[2]}.${ipArray[1]}.${ipArray[0]}.in-addr.arpa`
        let response = await fetch(`https://cloudflare-dns.com/dns-query?name=${domain}&type=PTR`, fetchInit)
        let result = await response.json()
        if (result.Answer !== undefined) {
          answer.ptr = result.Answer[0].data
        }
      } else if (answer.type == 28) {
        let ipArray = answer.data.split(":")
        if (ipArray.indexOf("") > -1) {
          let index = ipArray.indexOf("0000")
          while (ipArray.length < 8) {
            ipArray.splice(index, 0, "0000")
          }

        }
        ipArray.forEach(function (part, index) {
          this[index] = this[index].padStart(4, "0")
        }, ipArray)
        ipArray = ipArray.join("").split("").reverse()
        let domain = ""
        for (char of ipArray) {
          domain += `${char}.`
        }
        domain += `ip6.arpa`
        let response = await fetch(`https://cloudflare-dns.com/dns-query?name=${domain}&type=PTR`, fetchInit)
        let result = await response.json()
        if (result.Answer !== undefined) {
          answer.ptr = result.Answer[0].data
        }
      }
    }
  }
  return input
}

function convertTTL(seconds) {
  switch (true) {
    case seconds < 60:
      return `${seconds} sec`
    case seconds < 3600:
      return `${Math.round((seconds / 60) * 10) / 10} min`
    case seconds < 86400:
      return `${Math.round((seconds / 60 / 60) * 10) / 10} h`
    default:
      return `${Math.round((seconds / 60 / 60 / 24) * 10) / 10} d`
  }
}

function formatData(input) {
  let data = []
  if ("Answer" in input) {
    if (input.Question[0].type == 1 || input.Question[0].type == 28) {
      data.push({
        type: "hostname",
        name: input.Answer[0].name,
        ttl: "",
        data: ""
      })
    }
    input.Answer.forEach(answer => {
      data.push({
        type: translateType(answer.type),
        name: "",
        ttl: convertTTL(answer.TTL),
        data: answer.data + (answer.ptr ? ` = ${answer.ptr}` : "")
      })
    })
    // Add spacer after each group (just like the original formatText did with "<tr/>")
    data.push({
      type: "spacer",
      name: "",
      ttl: "",
      data: ""
    })
  }
  return data
}

app.http('dns', {
  methods: ['GET'],
  authLevel: 'anonymous',
  handler: async (request, context) => {
    let dnsData = []

    const { searchParams } = new URL(request.url)
    const domain = searchParams.get('domain')

    // Get A and DNSSEC status
    let response = await fetch(`https://cloudflare-dns.com/dns-query?name=${domain}&type=A`, fetchInit)
    let result = await response.json()
    
    // Add DNSSEC status
    dnsData.push({
      type: "DNSSEC",
      name: "",
      ttl: "",
      data: result.AD.toString()
    })
    
    // Add spacer after DNSSEC
    dnsData.push({
      type: "spacer",
      name: "",
      ttl: "",
      data: ""
    })
    
    result = await getPTR(result)
    dnsData = dnsData.concat(formatData(result))

    // Get AAAA
    response = await fetch(`https://cloudflare-dns.com/dns-query?name=${domain}&type=AAAA`, fetchInit)
    result = await response.json()
    result = await getPTR(result)
    dnsData = dnsData.concat(formatData(result))

    // Get www. A
    response = await fetch(`https://cloudflare-dns.com/dns-query?name=www.${domain}&type=A`, fetchInit)
    result = await response.json()
    result = await getPTR(result)
    dnsData = dnsData.concat(formatData(result))

    // Get www. AAAA
    response = await fetch(`https://cloudflare-dns.com/dns-query?name=www.${domain}&type=AAAA`, fetchInit)
    result = await response.json()
    result = await getPTR(result)
    dnsData = dnsData.concat(formatData(result))

    // Get mail. A
    response = await fetch(`https://cloudflare-dns.com/dns-query?name=mail.${domain}&type=A`, fetchInit)
    result = await response.json()
    result = await getPTR(result)
    dnsData = dnsData.concat(formatData(result))

    // Get mail. AAAA
    response = await fetch(`https://cloudflare-dns.com/dns-query?name=mail.${domain}&type=AAAA`, fetchInit)
    result = await response.json()
    result = await getPTR(result)
    dnsData = dnsData.concat(formatData(result))

    // Get MX
    response = await fetch(`https://cloudflare-dns.com/dns-query?name=${domain}&type=MX`, fetchInit)
    result = await response.json()
    dnsData = dnsData.concat(formatData(result))

    // Get TXT
    response = await fetch(`https://cloudflare-dns.com/dns-query?name=${domain}&type=TXT`, fetchInit)
    result = await response.json()
    dnsData = dnsData.concat(formatData(result))

    // Get NS
    response = await fetch(`https://cloudflare-dns.com/dns-query?name=${domain}&type=NS`, fetchInit)
    result = await response.json()
    dnsData = dnsData.concat(formatData(result))

    return Response.json(dnsData)
  }
});

app.http('whois', {
  methods: ['GET'],
  authLevel: 'anonymous',
  handler: async (request, context) => {

    const whoiser = require('whoiser')

    const { searchParams } = new URL(request.url)
    const domain = searchParams.get('domain')

    const whoisResponse = await whoiser(domain, {raw: true})

    let responseText = ""

    for (const part in whoisResponse) {
      responseText += whoisResponse[part].__raw
    }

    return new Response(responseText)

  }
});