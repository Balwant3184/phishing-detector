import whois
import datetime

def get_domain_age(url):
    try:
        domain = url.replace("http://", "").replace("https://", "").split("/")[0]

        w = whois.whois(domain)

        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if creation_date:
            age_days = (datetime.datetime.now() - creation_date).days
            return age_days

    except Exception as e:
        print("Domain age check failed:", e)

    # FAIL SAFE
    return 0
